import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { readClaimsTable } from "@fieldstationsh/core";
import { containsPersonalData, containsSecret, readFieldstationConfig } from "@fieldstationsh/github";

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
  secretToolEacces: boolean;
  sshKeygenMissing: boolean;
  agents: readonly string[];
  containers: readonly string[];
  containerDaemonDown: boolean;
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
        assert.deepEqual(args, ["auth", "status", "--hostname", "github.com", "--active"]);
        return overrides.ghAuthed === false
          ? { status: 1, stdout: "", stderr: "not logged in" }
          : {
              status: 0,
              stdout: "",
              stderr: "Logged in to github.com account sensitive-user (alice@example.com)\nToken: ghp_secretvalueneverprinted1234567890",
            };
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
      if (overrides.secretToolEacces) {
        return { status: 1, stdout: "", stderr: "EACCES", errorCode: "EACCES" };
      }
      return overrides.secretToolMissing
        ? { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" }
        : { status: 0, stdout: "secret-tool 0.21.4\n", stderr: "" };
    }
    if (command === "ssh-keygen") {
      return overrides.sshKeygenMissing
        ? { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" }
        : { status: 1, stdout: "", stderr: "usage: ssh-keygen [-q] ..." };
    }
    if (command === "claude" || command === "codex" || command === "gemini") {
      return agents.has(command)
        ? { status: 0, stdout: `${command} 1.0.0\n`, stderr: "" }
        : { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
    }
    if (command === "docker" || command === "podman") {
      if (!containers.has(command)) {
        return { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
      }
      if (args[0] === "info") {
        return overrides.containerDaemonDown
          ? { status: 1, stdout: "", stderr: "cannot connect to daemon" }
          : { status: 0, stdout: "Server: running\n", stderr: "" };
      }
      return { status: 0, stdout: `${command} version 27.0.0\n`, stderr: "" };
    }
    return { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
  };
}

describe("fst init", () => {
  test("scaffolds a valid, zero-secret, zero-PII .fieldstation.json matched to high-risk paths without over-broadening filenames or crashing on bracket dirs", async () => {
    const repo = makeTempRepo("init-high-risk");
    writeFileSync(
      join(repo, "package.json"),
      JSON.stringify({ name: "demo-shop", devDependencies: { vite: "^6.0.0" } }),
    );
    const initRuntime: InitRuntime = {
      listRepoFiles: () => [
        "app/api/auth/[...nextauth]/route.ts",
        "src/auth/login.ts",
        "src/auth/session/cookie.ts",
        "src/billing/checkout.ts",
        "src/cart.tsx",
        "docs/security.md",
        "prisma/migrations/001_init.sql",
        ".github/workflows/ci.yml",
        "src/auth/ghp_1234567890abcdefghij1234567890.ts",
        "src/ui/button.tsx",
      ],
    };

    const res = await runCli(["init", "--yes"], { cwd: repo, initRuntime });
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stdout, /Fieldstation initialized/);
    assert.match(res.stdout, /--workflow-only/);
    assert.equal(res.stdout.includes("--with-workflow --force"), false, "next steps must not advise wiping tuned config");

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
    // Next.js `[...nextauth]` collapses safely to `app/api/auth/**`; filename-only `docs/security.md` does NOT broaden `docs/**`
    assert.deepEqual(parsed.policies[0]!.paths, ["app/api/auth/**", "src/auth/**", "docs/security.md"]);
    // Filename-only `src/cart.tsx` does NOT broaden `src/**`
    assert.deepEqual(parsed.policies[1]!.paths, ["src/billing/**", "src/cart.tsx"]);
  });

  test("walks real filesystem skipping symlinks and IGNORED_DIRS, and falls back deterministically on minimal repos", async () => {
    const repo = makeTempRepo("init-fs-walk");
    mkdirSync(join(repo, "node_modules", "auth"), { recursive: true });
    writeFileSync(join(repo, "node_modules", "auth", "index.js"), "");
    mkdirSync(join(repo, "src", "billing"), { recursive: true });
    writeFileSync(join(repo, "src", "billing", "pay.ts"), "");
    symlinkSync(join(repo, "src"), join(repo, "loop-link"), process.platform === "win32" ? "junction" : undefined);

    const res = await runCli(["init", "--yes", "--json"], { cwd: repo });
    assert.equal(res.code, 0, res.stderr);
    const payload = JSON.parse(res.stdout) as InitJsonOutput;
    assert.deepEqual(payload.detectedCategories, ["billing"]);
    assert.deepEqual(payload.config?.policies[0]!.paths, ["src/billing/**"]);

    // Empty repo falls back to `ci-and-workflows`
    const emptyRepo = makeTempRepo("init-empty");
    const emptyRes = await runCli(["init", "--yes", "--json"], {
      cwd: emptyRepo,
      initRuntime: { listRepoFiles: () => [] } satisfies InitRuntime,
    });
    assert.equal(emptyRes.code, 0, emptyRes.stderr);
    const emptyPayload = JSON.parse(emptyRes.stdout) as InitJsonOutput;
    assert.equal(emptyPayload.schema, AGENT_INIT_SCHEMA);
    assert.equal(emptyPayload.config?.policies[0]!.id, "ci-and-workflows");
  });

  test("refuses to follow symlinks (including dangling symlinks and .gitignore symlinks)", async () => {
    const repo = makeTempRepo("init-symlink-refuse");
    const outsideTarget = join(rootDir, "outside-secret.txt");
    symlinkSync(outsideTarget, join(repo, ".fieldstation.json"));

    const res = await runCli(["init", "--yes"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => [] } satisfies InitRuntime,
    });
    assert.equal(res.code, 1);
    assert.match(res.stderr, /Refusing to follow symlink/);
    assert.equal(existsSync(outsideTarget), false);

    const repo2 = makeTempRepo("init-gitignore-symlink");
    const outsideGitignore = join(rootDir, "outside-gitignore");
    writeFileSync(outsideGitignore, "keep-me\n");
    symlinkSync(outsideGitignore, join(repo2, ".gitignore"));

    const res2 = await runCli(["init", "--yes", "--gitignore"], {
      cwd: repo2,
      initRuntime: { listRepoFiles: () => [] } satisfies InitRuntime,
    });
    assert.equal(res2.code, 1);
    assert.match(res2.stderr, /Refusing to follow symlink/);
    assert.equal(readFileSync(outsideGitignore, "utf8"), "keep-me\n");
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

  test("refuses to overwrite existing files without --force; --workflow-only adds workflow without touching tuned config", async () => {
    const repo = makeTempRepo("init-force-and-workflow-only");
    const initRuntime: InitRuntime = { listRepoFiles: () => ["src/index.ts"] };

    const first = await runCli(["init", "--yes"], { cwd: repo, initRuntime });
    assert.equal(first.code, 0, first.stderr);
    const customConfig = readFileSync(join(repo, ".fieldstation.json"), "utf8").replace("standard", "deep");
    writeFileSync(join(repo, ".fieldstation.json"), customConfig);

    // Adding workflow via --workflow-only preserves tuned .fieldstation.json
    const wfOnly = await runCli(["init", "--workflow-only", "--workflow-ref", "v0.2.0", "--json"], {
      cwd: repo,
      initRuntime,
    });
    assert.equal(wfOnly.code, 0, wfOnly.stderr);
    assert.equal(readFileSync(join(repo, ".fieldstation.json"), "utf8"), customConfig);
    const wfJson = JSON.parse(wfOnly.stdout) as InitJsonOutput;
    assert.equal(wfJson.config, null);
    assert.deepEqual(wfJson.files, [{ path: ".github/workflows/fieldstation.yml", action: "create" }]);

    // Re-running without --force refuses overwrite
    const second = await runCli(["init", "--yes", "--with-workflow"], { cwd: repo, initRuntime });
    assert.equal(second.code, 1);
    assert.match(second.stderr, /Refusing to overwrite existing file/);
    assert.match(second.stderr, /\.fieldstation\.json/);
    assert.match(second.stderr, /\.github\/workflows\/fieldstation\.yml/);
    assert.match(second.stderr, /--force/);

    // --force overwrites both
    const forced = await runCli(["init", "--yes", "--with-workflow", "--force", "--json"], { cwd: repo, initRuntime });
    assert.equal(forced.code, 0, forced.stderr);
    const payload = JSON.parse(forced.stdout) as InitJsonOutput;
    assert.deepEqual(
      payload.files.map((f) => `${f.path}:${f.action}`),
      [".fieldstation.json:overwrite", ".github/workflows/fieldstation.yml:overwrite"],
    );
  });

  test("--with-workflow generates a fork-safe workflow and --gitignore appends cleanly to existing files", async () => {
    const repo = makeTempRepo("init-workflow");
    writeFileSync(join(repo, ".gitignore"), "node_modules/");
    const res = await runCli(["init", "--yes", "--with-workflow", "--gitignore"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/checkout/pay.ts"] } satisfies InitRuntime,
    });
    assert.equal(res.code, 0, res.stderr);

    const workflowPath = join(repo, ".github/workflows/fieldstation.yml");
    assert.equal(existsSync(workflowPath), true);
    const content = readFileSync(workflowPath, "utf8");
    assert.equal(content.includes("pull_request_target"), false, "must never use pull_request_target");
    assert.match(content, /ref:\s*\$\{\{\s*github\.event\.pull_request\.base\.ref\s*\}\}/);
    assert.match(content, /persist-credentials:\s*false/);
    assert.match(content, /uses:\s*fieldstation\/fieldstation@v\d+\.\d+\.\d+/);
    assert.equal(/playwright|chromium|@fieldstationsh\/verifier|fst verify|fst triage/i.test(content), false);
    assert.equal(content.includes("--run-by person"), false);
    assert.equal(/^\s*run:\s*/m.test(content), false);

    // Appended newline + `.fieldstation/` and idempotent on rerun
    const gitignorePath = join(repo, ".gitignore");
    assert.equal(readFileSync(gitignorePath, "utf8"), "node_modules/\n.fieldstation/\n");
    const rerun = await runCli(["init", "--yes", "--gitignore", "--force", "--json"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/checkout/pay.ts"] } satisfies InitRuntime,
    });
    assert.equal(rerun.code, 0, rerun.stderr);
    const rerunJson = JSON.parse(rerun.stdout) as InitJsonOutput;
    assert.equal(rerunJson.files.find((f) => f.path === ".gitignore")?.action, "unchanged");
  });

  test("rejects unknown flags, invalid --workflow-ref, and --workflow-ref without --with-workflow", async () => {
    const badFlag = await runCli(["init", "--bogus"]);
    assert.equal(badFlag.code, 2);
    assert.match(badFlag.stderr, /Unknown argument/);

    const badRef = await runCli(["init", "--with-workflow", "--workflow-ref", "v0.2.0; rm -rf /"]);
    assert.equal(badRef.code, 2);
    assert.match(badRef.stderr, /Invalid --workflow-ref/);

    const dotDotRef = await runCli(["init", "--with-workflow", "--workflow-ref", "../main"]);
    assert.equal(dotDotRef.code, 2);

    const orphanRef = await runCli(["init", "--workflow-ref", "v0.2.0"]);
    assert.equal(orphanRef.code, 2);
    assert.match(orphanRef.stderr, /--workflow-ref requires/);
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
    assert.equal(jsonRes.stdout.includes(secretToken), false);
    assert.equal(containsSecret(jsonRes.stdout), false);
    assert.equal(containsPersonalData(jsonRes.stdout), false);

    const parsed = JSON.parse(jsonRes.stdout) as DoctorJsonOutput;
    assert.equal(parsed.schema, AGENT_DOCTOR_SCHEMA);
    assert.equal(parsed.mode, "ci");
    assert.equal(parsed.ok, true);
    assert.equal(parsed.summary.fail, 0);
    assert.equal(parsed.summary.warn, 1);
    assert.equal(parsed.checks.every((c) => c.group === "core"), true);

    const humanRes = await runCli(["doctor", "--ci"], {
      cwd: repo,
      env: { GITHUB_TOKEN: secretToken },
      doctorRuntime: runtime,
    });
    assert.equal(humanRes.code, 0);
    assert.equal(humanRes.stdout.includes(secretToken), false);
    assert.match(humanRes.stdout, /Local Verifier: skipped \(--ci\)/);
    assert.ok(humanRes.stdout.trimEnd().split("\n").length <= 20);
  });

  test("local mode checks Chromium, macOS/Linux keyring, agents, and container daemon liveness", async () => {
    const repo = makeTempRepo("doctor-local-ok");
    await runCli(["init", "--yes"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/index.ts"] } satisfies InitRuntime,
    });

    // macOS with running Docker daemon
    const macRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "darwin",
        exec: createMockDoctorExec({ ghAuthed: true, ghPrArtifact: true, agents: ["claude", "gemini"], containers: ["docker"] }),
        fileExists: (p) => p === "/usr/bin/security" || existsSync(p),
        findChromium: () => "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      } satisfies DoctorRuntime,
    });
    assert.equal(macRes.code, 0, macRes.stderr);
    assert.equal(containsSecret(macRes.stdout), false);
    assert.equal(containsPersonalData(macRes.stdout), false);
    const macParsed = JSON.parse(macRes.stdout) as DoctorJsonOutput;
    assert.equal(macParsed.checks.find((c) => c.id === "container")?.status, "pass");
    assert.match(macParsed.checks.find((c) => c.id === "container")!.detail, /ready: docker/);

    // macOS with stopped Docker daemon and locked keychain -> warns instead of falsely passing
    const stoppedRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "darwin",
        exec: createMockDoctorExec({ keychainLocked: true, containers: ["docker"], containerDaemonDown: true }),
        fileExists: (p) => p === "/usr/bin/security" || existsSync(p),
        findChromium: () => null,
      } satisfies DoctorRuntime,
    });
    assert.equal(stoppedRes.code, 0);
    const stoppedParsed = JSON.parse(stoppedRes.stdout) as DoctorJsonOutput;
    assert.equal(stoppedParsed.checks.find((c) => c.id === "keyring")?.status, "warn");
    assert.equal(stoppedParsed.checks.find((c) => c.id === "container")?.status, "warn");
    assert.match(stoppedParsed.checks.find((c) => c.id === "container")!.detail, /daemon is not running/);

    // Linux with EACCES on secret-tool -> warns instead of falsely passing
    const linuxRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "linux",
        exec: createMockDoctorExec({ ghMissing: true, secretToolEacces: true, agents: [], containers: [] }),
        findChromium: () => null,
      } satisfies DoctorRuntime,
    });
    assert.equal(linuxRes.code, 0);
    const linuxParsed = JSON.parse(linuxRes.stdout) as DoctorJsonOutput;
    assert.equal(linuxParsed.checks.find((c) => c.id === "keyring")?.status, "warn");
  });

  test("returns non-zero on hard blockers and redacts secrets even in malformed JSON SyntaxError messages", async () => {
    const repo = makeTempRepo("doctor-blockers");
    // Malformed JSON containing a raw secret so V8's JSON.parse error message quotes it -> exercises sanitizeConfigError!
    writeFileSync(join(repo, ".fieldstation.json"), "{ ghp_1234567890abcdefghij1234567890: bad }");

    const res = await runCli(["doctor", "--ci", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "20.18.0",
        platform: "linux",
        exec: createMockDoctorExec({ patchIdBroken: true }),
      } satisfies DoctorRuntime,
    });
    assert.equal(res.code, 1);
    assert.equal(containsSecret(res.stdout), false, "malformed JSON error must never echo raw secret");
    assert.equal(containsPersonalData(res.stdout), false);

    const parsed = JSON.parse(res.stdout) as DoctorJsonOutput;
    assert.equal(parsed.ok, false);
    assert.equal(parsed.summary.fail, 3);
    assert.equal(parsed.checks.find((c) => c.id === "node")?.status, "fail");
    assert.equal(parsed.checks.find((c) => c.id === "git")?.status, "fail");
    assert.equal(parsed.checks.find((c) => c.id === "config")?.status, "fail");

    // Missing explicit --config is a hard blocker
    const missingCfg = await runCli(["doctor", "--ci", "--config", "does-not-exist.json", "--json"], {
      cwd: repo,
      doctorRuntime: { nodeVersion: "24.4.0", exec: createMockDoctorExec() },
    });
    assert.equal(missingCfg.code, 1);
    assert.equal((JSON.parse(missingCfg.stdout) as DoctorJsonOutput).checks.find((c) => c.id === "config")?.status, "fail");
  });

  test("fst doctor checks FIELDSTATION_SECRET_HELPER non-destructively without executing it", async () => {
    const repo = makeTempRepo("doctor-secret-helper");
    let invokedHelper = false;
    const baseExec = createMockDoctorExec();
    const exec: DoctorExec = (cmd, args, opts) => {
      if (cmd.includes("secret-helper")) invokedHelper = true;
      return baseExec(cmd, args, opts);
    };

    const okRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {
        FIELDSTATION_SECRET_HELPER: "/usr/local/bin/fst-secret-helper",
        FIELDSTATION_GITHUB_TOKEN_HELPER: "/usr/local/bin/fst-gh-token-helper",
      },
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "darwin",
        exec,
        fileExists: (p) => p === "/usr/local/bin/fst-secret-helper" || p === "/usr/local/bin/fst-gh-token-helper",
        findChromium: () => "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      } satisfies DoctorRuntime,
    });
    assert.equal(okRes.code, 0);
    assert.equal(invokedHelper, false, "fst doctor must never execute FIELDSTATION_SECRET_HELPER");
    const okParsed = JSON.parse(okRes.stdout) as DoctorJsonOutput;
    const keyringPass = okParsed.checks.find((c) => c.id === "keyring");
    assert.equal(keyringPass?.status, "pass");
    assert.match(keyringPass?.detail ?? "", /external helper \(fst-secret-helper\)/);
    const ghAuthPass = okParsed.checks.find((c) => c.id === "github-auth");
    assert.equal(ghAuthPass?.status, "pass");
    assert.match(ghAuthPass?.detail ?? "", /FIELDSTATION_GITHUB_TOKEN_HELPER/);

    const invalidRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {
        GITHUB_TOKEN: "tok",
        FIELDSTATION_SECRET_HELPER: "./relative-helper",
        FIELDSTATION_GITHUB_TOKEN_HELPER: "./relative-gh-helper",
      },
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "darwin",
        exec,
        fileExists: () => false,
        findChromium: () => null,
      } satisfies DoctorRuntime,
    });
    assert.equal(invalidRes.code, 0);
    const invalidParsed = JSON.parse(invalidRes.stdout) as DoctorJsonOutput;
    const keyringWarn = invalidParsed.checks.find((c) => c.id === "keyring");
    assert.equal(keyringWarn?.status, "warn");
    assert.match(keyringWarn?.detail ?? "", /FIELDSTATION_SECRET_HELPER is invalid/);
    const ghAuthWarn = invalidParsed.checks.find((c) => c.id === "github-auth");
    assert.equal(ghAuthWarn?.status, "warn");
    assert.match(ghAuthWarn?.detail ?? "", /FIELDSTATION_GITHUB_TOKEN_HELPER is invalid/);
  });

  test("fst doctor detects Windows Chrome and Windows DPAPI (CurrentUser) keyring cleanly (#42)", async () => {
    const repo = makeTempRepo("doctor-win32");
    let probedPs = false;
    const exec: DoctorExec = (cmd, args) => {
      if (cmd === "git" && args[0] === "--version") return { status: 0, stdout: "git version 2.47.0\n", stderr: "" };
      if (cmd === "git" && args[0] === "patch-id") return { status: 0, stdout: FAKE_PATCH_ID, stderr: "" };
      if (cmd === "gh" && args[0] === "--version") return { status: 0, stdout: "gh version 2.63.0\n", stderr: "" };
      if (cmd.toLowerCase().includes("powershell")) {
        probedPs = true;
        return { status: 0, stdout: "CurrentUser\n", stderr: "" };
      }
      return { status: 1, stdout: "", stderr: "", errorCode: "ENOENT" };
    };

    const winChrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
    const winPs = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    const okRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {
        GITHUB_TOKEN: "tok",
        LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local",
        ProgramFiles: "C:\\Program Files",
        SystemRoot: "C:\\Windows",
      },
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "win32",
        exec,
        fileExists: (p) => p === winChrome || p === winPs,
      } satisfies DoctorRuntime,
    });
    assert.equal(okRes.code, 0, okRes.stderr);
    assert.equal(probedPs, true);
    const parsed = JSON.parse(okRes.stdout) as DoctorJsonOutput;
    const chromiumCheck = parsed.checks.find((c) => c.id === "chromium");
    assert.equal(chromiumCheck?.status, "pass");
    assert.match(chromiumCheck?.detail ?? "", /chrome\.exe/);
    const keyringCheck = parsed.checks.find((c) => c.id === "keyring");
    assert.equal(keyringCheck?.status, "pass");
    assert.match(keyringCheck?.detail ?? "", /Windows DPAPI \(CurrentUser\) available/);

    // Missing LOCALAPPDATA warns cleanly without executing PowerShell
    probedPs = false;
    const missingEnvRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: { GITHUB_TOKEN: "tok" },
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "win32",
        exec,
        fileExists: () => false,
      } satisfies DoctorRuntime,
    });
    assert.equal(missingEnvRes.code, 0);
    assert.equal(probedPs, false);
    const missingParsed = JSON.parse(missingEnvRes.stdout) as DoctorJsonOutput;
    const missingKeyring = missingParsed.checks.find((c) => c.id === "keyring");
    assert.equal(missingKeyring?.status, "warn");
    assert.match(missingKeyring?.detail ?? "", /LOCALAPPDATA is missing or not a local drive path/);
  });

  test(
    "fst doctor detects live Windows DPAPI keyring and local browser on win32",
    { skip: process.platform !== "win32" },
    async () => {
      const repo = makeTempRepo("doctor-win-live");
      const res = await runCli(["doctor", "--json"], { cwd: repo });
      const parsed = JSON.parse(res.stdout) as DoctorJsonOutput;
      assert.equal(parsed.schema, AGENT_DOCTOR_SCHEMA);
      const keyring = parsed.checks.find((c) => c.id === "keyring");
      assert.equal(keyring?.status, "pass", `expected live Windows DPAPI pass, got: ${JSON.stringify(keyring)}`);
      assert.match(keyring?.detail ?? "", /Windows DPAPI \(CurrentUser\)/);
      const chromium = parsed.checks.find((c) => c.id === "chromium");
      assert.ok(chromium, "doctor must report chromium check on win32");
      assert.equal(chromium.status === "pass" || chromium.status === "warn", true);
    },
  );

  test("fst init --with-pr-template scaffolds a zero-PII claims-table-1 PR template and enables pr-body claims (#42)", async () => {
    const repo = makeTempRepo("init-pr-template");
    const initRuntime: InitRuntime = {
      listRepoFiles: () => ["src/auth/login.ts", "package.json"],
    };

    // 1. Dry-run plans both .fieldstation.json (with claims.places: ["pr-body"]) and .github/pull_request_template.md
    const dryRes = await runCli(["init", "--yes", "--with-pr-template", "--dry-run", "--json"], {
      cwd: repo,
      initRuntime,
    });
    assert.equal(dryRes.code, 0, dryRes.stderr);
    const dryOut = JSON.parse(dryRes.stdout) as InitJsonOutput;
    assert.deepEqual(
      dryOut.files.map((f) => f.path),
      [".fieldstation.json", ".github/pull_request_template.md"],
    );
    assert.deepEqual(dryOut.config?.claims, {
      places: ["pr-body"],
      checkboxes: [],
      grammar: "claims-table-1",
    });
    assert.equal(existsSync(join(repo, ".github/pull_request_template.md")), false);

    // 2. Real write creates valid .fieldstation.json + claims-table-1 PR template with zero secrets/PII
    const writeRes = await runCli(["init", "--yes", "--with-pr-template"], {
      cwd: repo,
      initRuntime,
    });
    assert.equal(writeRes.code, 0, writeRes.stderr);
    const tplPath = join(repo, ".github/pull_request_template.md");
    assert.equal(existsSync(tplPath), true);
    const tplContent = readFileSync(tplPath, "utf8");
    assert.equal(containsSecret(tplContent), false);
    assert.equal(containsPersonalData(tplContent), false);

    // Verify @fieldstationsh/core parses the scaffolded PR template cleanly under claims-table-1!
    const tableRead = readClaimsTable(tplContent, "claims-table-1");
    assert.equal(tableRead.kind, "read");
    assert.equal(tableRead.rows.length, 1);
    assert.equal(tableRead.rows[0]!.kind, "claim");

    const parsedCfg = readFieldstationConfig(join(repo, ".fieldstation.json"));
    assert.deepEqual(parsedCfg.claims?.places, ["pr-body"]);

    // 3. Refuses to overwrite existing PR template without --force; overwrites with --force
    writeFileSync(tplPath, "# Custom PR template\n", "utf8");
    const conflictRes = await runCli(["init", "--yes", "--with-pr-template"], {
      cwd: repo,
      initRuntime,
    });
    assert.equal(conflictRes.code, 1);
    assert.match(conflictRes.stderr, /\.github\/pull_request_template\.md/);
    assert.equal(readFileSync(tplPath, "utf8"), "# Custom PR template\n");

    const forceRes = await runCli(["init", "--yes", "--with-pr-template", "--force"], {
      cwd: repo,
      initRuntime,
    });
    assert.equal(forceRes.code, 0, forceRes.stderr);
    assert.match(readFileSync(tplPath, "utf8"), /## Claims/);
  });
});
