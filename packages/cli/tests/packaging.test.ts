import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, relative } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const WIN32_SHELL = process.platform === "win32";

import { apiRoot, parseFieldstationConfig, readFieldstationConfig, type Fetch, type GitHubResponse } from "@fieldstationsh/github";

import { runCli } from "../src/main.ts";

const repoRoot = new URL("../../../", import.meta.url);
const repoRootPath = fileURLToPath(repoRoot);
const cliEntry = new URL("../src/main.ts", import.meta.url);
const cliDistEntry = new URL("../dist/main.js", import.meta.url);

const PUBLISHABLE_PACKAGES = [
  { dir: "core", name: "@fieldstationsh/core", expectedMain: "./dist/index.js", expectedTypes: "./dist/index.d.ts" },
  { dir: "github", name: "@fieldstationsh/github", expectedMain: "./dist/index.js", expectedTypes: "./dist/index.d.ts" },
  { dir: "verifier", name: "@fieldstationsh/verifier", expectedMain: "./dist/index.js", expectedTypes: "./dist/index.d.ts" },
  { dir: "cli", name: "@fieldstationsh/cli", expectedMain: "./dist/main.js", expectedTypes: "./dist/main.d.ts" },
  { dir: "fieldstation", name: "fieldstation", expectedMain: "./dist/index.js", expectedTypes: "./dist/index.d.ts" },
] as const;

async function seedMinimalTenant(tenantDir: string): Promise<void> {
  const BASE_SHA = "1111111111111111111111111111111111111111";
  const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
  const HEAD_SHA = "f242075aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const TREE_SHA = "6666666666666666666666666666666666666666";
  const ROOT = "GET /repos/acme/shop";
  const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

  const responses = new Map<string, GitHubResponse>([
    [
      `${ROOT}/pulls/1`,
      {
        status: 200,
        body: {
          number: 1,
          state: "open",
          merged: false,
          merge_commit_sha: null,
          merged_at: null,
          merged_by: null,
          created_at: "2026-12-18T09:00:00Z",
          user: { id: 101, login: "alice-dev", type: "User" },
          head: { sha: HEAD_SHA },
          base: { sha: BASE_SHA },
          commits: 1,
          changed_files: 1,
          body: "Tarball smoke fixture.",
        },
      },
    ],
    [page1("pulls/1/reviews"), { status: 200, body: [] }],
    [
      page1("pulls/1/commits"),
      {
        status: 200,
        body: [
          {
            sha: HEAD_SHA,
            commit: { message: "Init", committer: { date: "2026-12-18T09:10:00Z" }, tree: { sha: TREE_SHA } },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
        ],
      },
    ],
    [page1("pulls/1/files"), { status: 200, body: [{ filename: "src/index.ts", previous_filename: null }] }],
    [`${ROOT}/compare/${BASE_SHA}...${HEAD_SHA}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
    [page1(`commits/${HEAD_SHA}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } }],
    [page1(`commits/${HEAD_SHA}/statuses`), { status: 200, body: [] }],
    [
      `${ROOT}/commits/${HEAD_SHA}`,
      {
        status: 200,
        body: {
          sha: HEAD_SHA,
          commit: { committer: { date: "2026-12-18T09:10:00Z" }, tree: { sha: TREE_SHA } },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "src/index.ts" }],
        },
      },
    ],
    [
      `${ROOT}/commits/${MERGE_BASE_SHA}`,
      {
        status: 200,
        body: {
          sha: MERGE_BASE_SHA,
          commit: { committer: { date: "2026-12-17T09:00:00Z" }, tree: { sha: TREE_SHA } },
          parents: [],
          files: [],
        },
      },
    ],
  ]);

  let seq = 0;
  const fetchFn: Fetch = async (url) => {
    const req = `GET ${url.slice(apiRoot.length)}`;
    const r = responses.get(req) ?? { status: 404, body: { message: "Not Found" } };
    return {
      status: r.status ?? 500,
      headers: { get: () => null },
      text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)),
    };
  };

  const res = await runCli(["collect", "acme/shop#1", "--tenant", tenantDir, "--tenant-id", "acme", "--json"], {
    env: { GITHUB_TOKEN: "test-token" },
    resolveToken: () => "test-token",
    collectDeps: {
      now: () => "2026-12-18T09:15:00Z",
      random: () => (++seq).toString(16).padStart(12, "0"),
      fetchFn,
    },
  });
  assert.equal(res.code, 0, res.stderr);
}

describe("v0.2 packaging, compiled dist/ build, CLI bin entrypoints, and GitHub workflows", () => {
  test("source (--conditions=@fieldstationsh/source) and compiled dist/main.js --help list all commands", () => {
    const expectedCommands = [
      "fst init",
      "fst doctor",
      "fst collect",
      "fst brief",
      "fst export",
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
    ];

    const srcRes = spawnSync(
      process.execPath,
      ["--conditions=@fieldstationsh/source", fileURLToPath(cliEntry), "--help"],
      { encoding: "utf8" },
    );
    assert.equal(srcRes.status, 0, srcRes.stderr);
    for (const cmd of expectedCommands) {
      assert.ok(srcRes.stdout.includes(cmd), `source USAGE must document ${cmd}`);
    }

    assert.equal(existsSync(cliDistEntry), true, "packages/cli/dist/main.js must be built before tests");
    const distRes = spawnSync(process.execPath, [fileURLToPath(cliDistEntry), "--help"], { encoding: "utf8" });
    assert.equal(distRes.status, 0, distRes.stderr);
    for (const cmd of expectedCommands) {
      assert.ok(distRes.stdout.includes(cmd), `dist USAGE must document ${cmd}`);
    }
  });

  test("publishable package manifests enforce Node 24+, public dist/ exports, LICENSE/README, and zero core deps", () => {
    const versions = new Set<string>();
    for (const spec of PUBLISHABLE_PACKAGES) {
      const pkgDir = new URL(`packages/${spec.dir}/`, repoRoot);
      const pkg = JSON.parse(readFileSync(new URL("package.json", pkgDir), "utf8")) as {
        name: string;
        version: string;
        private?: boolean;
        license?: string;
        engines?: { node?: string };
        files?: string[];
        dependencies?: Record<string, string>;
        exports?: { "."?: { types?: string; default?: string } };
        publishConfig?: { access?: string; exports?: { "."?: { types?: string; default?: string } } };
        bin?: Record<string, string>;
      };

      assert.equal(pkg.name, spec.name);
      assert.notEqual(pkg.private, true, `${spec.name} must be publishable`);
      assert.equal(pkg.license, "MIT");
      assert.equal(pkg.engines?.node, ">=24.0.0");
      assert.equal(pkg.publishConfig?.access, "public");
      assert.deepEqual(pkg.files, ["dist", "README.md", "LICENSE"]);
      assert.equal(pkg.exports?.["."]?.default, spec.expectedMain);
      assert.equal(pkg.exports?.["."]?.types, spec.expectedTypes);
      assert.equal(pkg.publishConfig?.exports?.["."]?.default, spec.expectedMain);
      assert.equal(pkg.publishConfig?.exports?.["."]?.types, spec.expectedTypes);
      assert.equal(existsSync(new URL("LICENSE", pkgDir)), true, `${spec.name} must include LICENSE`);
      assert.equal(existsSync(new URL("README.md", pkgDir)), true, `${spec.name} must include README.md`);
      assert.equal(existsSync(new URL(spec.expectedMain, pkgDir)), true, `${spec.name} dist JS must exist`);
      assert.equal(existsSync(new URL(spec.expectedTypes, pkgDir)), true, `${spec.name} dist .d.ts must exist`);
      versions.add(pkg.version);

      if (spec.name === "@fieldstationsh/core") {
        assert.deepEqual(Object.keys(pkg.dependencies ?? {}), [], "@fieldstationsh/core must retain zero runtime dependencies");
      }
      if (spec.name === "@fieldstationsh/cli") {
        assert.deepEqual(pkg.bin, { fst: "./dist/main.js" });
      }
      if (spec.name === "fieldstation") {
        assert.deepEqual(pkg.bin, { fieldstation: "./dist/cli.js", fst: "./dist/cli.js" });
      }
    }
    assert.equal(versions.size, 1, "all publishable workspace packages must share one version");
  });

  test("compiled dist/ DAG boundary: CI code paths never statically import @fieldstationsh/verifier", () => {
    const cliDistDir = new URL("../dist/", import.meta.url);
    assert.equal(existsSync(cliDistDir), true, "packages/cli/dist/ must exist");
    const distJsFiles = readdirSync(cliDistDir, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".js"));
    const importVerifier = /(?:from|import\s*\()\s*["'](?:@fieldstationsh\/verifier|[^"']*packages\/verifier)/;

    const importers = distJsFiles
      .filter((f) => importVerifier.test(readFileSync(new URL(f, cliDistDir), "utf8")))
      .sort();
    assert.deepEqual(importers, [
      "creds-command.js",
      "doctor-verifier.js",
      "retest-command.js",
      "triage-command.js",
      "verify-command.js",
    ]);

    for (const ciFile of ["main.js", "commands.js", "brief-format.js", "output.js", "init-command.js", "doctor-command.js", "export-command.js"]) {
      const content = readFileSync(new URL(ciFile, cliDistDir), "utf8");
      assert.equal(importVerifier.test(content), false, `compiled ${ciFile} must never import @fieldstationsh/verifier`);
    }

    // Also confirm compiled packages/github/dist never imports verifier
    const githubDistDir = new URL("../../github/dist/", import.meta.url);
    const githubDistFiles = readdirSync(githubDistDir, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".js"));
    for (const f of githubDistFiles) {
      const content = readFileSync(new URL(f, githubDistDir), "utf8");
      assert.equal(importVerifier.test(content), false, `compiled github/${f} must never import @fieldstationsh/verifier`);
    }
  });

  test("README.md documents npm/npx installation and .fieldstation.json example parses cleanly", () => {
    const readme = readFileSync(new URL("README.md", repoRoot), "utf8");
    assert.match(readme, /npm install -g fieldstation/);
    assert.match(readme, /npx fieldstation/);
    assert.match(readme, /npx @fieldstationsh\/cli/);
    assert.match(readme, /fst init/);
    assert.match(readme, /fst doctor/);

    const match = /## Configuration \(`\.fieldstation\.json`\)[\s\S]*?```json\r?\n([\s\S]*?)\r?\n```/.exec(readme);
    assert.ok(match !== null, "README.md must contain a .fieldstation.json JSON code fence");
    const parsed = parseFieldstationConfig(JSON.parse(match[1]!));
    assert.equal(parsed.version, "1");
    assert.equal(parsed.policies.length, 1);
    assert.equal(parsed.profiles?.staging?.origin, "https://staging.example.com");

    const repoConfigPath = new URL(".fieldstation.json", repoRoot);
    assert.equal(existsSync(repoConfigPath), true, ".fieldstation.json must exist at repo root");
    const repoConfig = readFieldstationConfig(fileURLToPath(repoConfigPath));
    assert.equal(repoConfig.version, "1");
    assert.ok(repoConfig.policies.length >= 1);
  });

  test("action.yml is headless CI-only, wires governed/signing/bundle/tenant inputs and full/ledger outputs, guards fork PRs, and avoids shell interpolation", () => {
    const actionPath = new URL("action.yml", repoRoot);
    assert.equal(existsSync(actionPath), true, "action.yml must exist at repo root");
    const content = readFileSync(actionPath, "utf8");

    assert.equal(/playwright|chromium|@fieldstationsh\/verifier|fst verify|fst triage/i.test(content), false);
    assert.match(content, /version:\s*"12\.14\.0"/);
    assert.match(content, /--prod\s+--frozen-lockfile\s+--ignore-scripts/);
    assert.match(content, /head\.repo\.full_name == github\.repository/);
    assert.match(content, /--ci/);
    assert.equal(content.includes("--run-by person"), false);

    // Governed roster, allowed_signers, bundle, and tenant-dir inputs wired via env:
    assert.match(content, /^\s*governed:/m);
    assert.match(content, /^\s*allowed-signers:/m);
    assert.match(content, /^\s*bundle:/m);
    assert.match(content, /^\s*tenant-dir:/m);
    assert.match(content, /INPUT_GOVERNED:\s*\$\{\{\s*inputs\.governed\s*\}\}/);
    assert.match(content, /INPUT_ALLOWED_SIGNERS:\s*\$\{\{\s*inputs\.allowed-signers\s*\}\}/);
    assert.match(content, /INPUT_BUNDLE:\s*\$\{\{\s*inputs\.bundle\s*\}\}/);
    assert.match(content, /INPUT_TENANT_DIR:\s*\$\{\{\s*inputs\.tenant-dir\s*\}\}/);
    assert.match(content, /--governed "\$\{INPUT_GOVERNED\}"/);
    assert.match(content, /--allowed-signers "\$\{INPUT_ALLOWED_SIGNERS\}"/);
    assert.match(content, /--bundle "\$\{INPUT_BUNDLE\}"/);

    // Outputs include brief-path, json-brief-path, full-brief-path, ledger-path, and tenant-dir
    assert.match(content, /^\s*brief-path:/m);
    assert.match(content, /^\s*json-brief-path:/m);
    assert.match(content, /^\s*full-brief-path:/m);
    assert.match(content, /^\s*ledger-path:/m);
    assert.match(content, /^\s*tenant-dir:/m);
    assert.match(content, /steps\.collect\.outputs\.full-brief-path/);
    assert.match(content, /steps\.collect\.outputs\.ledger-path/);
    assert.match(content, /steps\.collect\.outputs\.tenant-dir/);
    assert.match(content, /\^\[\s*1-9\]\[0-9\]\*\$/);
    assert.match(content, /\[\[\s*-s\s+"\$\{FULL_BRIEF_MD\}"\s*\]\]/);
    assert.match(content, /\[\[\s*-s\s+"\$\{BRIEF_JSON\}"\s*\]\]/);
    assert.match(content, /COLLECT_STATUS.*-eq 0/);

    const runBlocks = content.split(/^\s*run:\s*\|/m).slice(1);
    assert.ok(runBlocks.length >= 2);
    for (const block of runBlocks) {
      const body = block.split(/^\s*-\s+name:/m)[0] ?? block;
      assert.equal(
        /\$\{\{/.test(body),
        false,
        "action.yml run blocks must pass all GitHub expressions via env: to prevent shell injection",
      );
      if (process.platform !== "win32") {
        const bashCheck = spawnSync("bash", ["-n"], { input: body, encoding: "utf8" });
        assert.equal(bashCheck.status, 0, bashCheck.stderr);
      }
    }
  });

  test(".github/workflows/release.yml splits build/test from OIDC publish without registry-url authToken or long-lived npm secrets", () => {
    const releasePath = new URL(".github/workflows/release.yml", repoRoot);
    assert.equal(existsSync(releasePath), true, ".github/workflows/release.yml must exist");
    const content = readFileSync(releasePath, "utf8");

    assert.match(content, /tags:\s*\r?\n\s*-\s*["']?v\*["']?/);
    assert.match(content, /build-and-test:/);
    assert.match(content, /publish:/);
    assert.match(content, /needs:\s*build-and-test/);
    assert.match(content, /environment:\s*release/);
    assert.match(content, /id-token:\s*write/);
    assert.match(content, /contents:\s*write/);
    assert.match(content, /TGZ_FILE="\.\/release-tarballs\/\$\{entry##\*:\}"/);
    assert.match(content, /npm stage publish "\$\{TGZ_FILE\}" --access public --provenance --tag "\$\{DIST_TAG\}"/);
    assert.match(content, /--provenance/);
    assert.match(content, /--access public/);
    assert.match(content, /pnpm check/);
    assert.match(content, /npm view /);
    assert.match(content, /gh "\$\{RELEASE_ARGS\[@\]\}"/);
    assert.equal(/registry-url:/i.test(content), false, "setup-node registry-url injects _authToken=${NODE_AUTH_TOKEN} and breaks OIDC");
    assert.equal(/NPM_TOKEN|NODE_AUTH_TOKEN/i.test(content), false, "release.yml must not rely on long-lived npm secrets");

    const runBlocks = content.split(/^\s*run:\s*\|/m).slice(1);
    assert.ok(runBlocks.length >= 4);
    for (const block of runBlocks) {
      const body = block.split(/^\s*-\s+name:/m)[0] ?? block;
      assert.equal(
        /\$\{\{/.test(body),
        false,
        "release.yml run blocks must pass expressions via env: to prevent shell injection",
      );
    }
  });

  test("isolated tarball smoke test installs packed .tgz packages into a fresh temp dir outside the workspace and runs under Node 24", async () => {
    const smokeRoot = mkdtempSync(join(tmpdir(), "fieldstation-tarball-smoke-"));
    try {
      const packDir = join(smokeRoot, "packs");
      const installDir = join(smokeRoot, "consumer");
      const workRepo = join(smokeRoot, "sample-repo");
      const seededTenant = join(smokeRoot, "seeded-tenant");
      mkdirSync(packDir, { recursive: true });
      mkdirSync(installDir, { recursive: true });
      mkdirSync(join(workRepo, "src", "auth"), { recursive: true });
      writeFileSync(join(workRepo, "src", "auth", "login.ts"), "export const login = () => true;\n");

      const hermeticNpmEnv: Record<string, string | undefined> = {
        ...process.env,
        NPM_CONFIG_USERCONFIG: join(smokeRoot, ".npmrc"),
        NPM_CONFIG_CACHE: join(smokeRoot, ".npm-cache"),
        npm_config_userconfig: join(smokeRoot, ".npmrc"),
        npm_config_cache: join(smokeRoot, ".npm-cache"),
      };
      writeFileSync(join(smokeRoot, ".npmrc"), "");

      // 1. Pack all 5 publishable packages via `pnpm pack`
      const tarballs = new Map<string, string>();
      for (const spec of PUBLISHABLE_PACKAGES) {
        const packRes = spawnSync(
          "pnpm",
          ["--filter", spec.name, "pack", "--pack-destination", packDir],
          { cwd: repoRootPath, encoding: "utf8", env: hermeticNpmEnv, shell: WIN32_SHELL },
        );
        assert.equal(packRes.status, 0, `pnpm pack failed for ${spec.name}: ${packRes.stderr}\n${packRes.stdout}`);
        const tgzName = packRes.stdout
          .trim()
          .split(/\r?\n/)
          .map((l) => l.trim())
          .findLast((l) => l.endsWith(".tgz"));
        assert.ok(tgzName, `expected .tgz output for ${spec.name}, got: ${packRes.stdout}`);
        const tgzPath = existsSync(tgzName) ? tgzName : join(packDir, tgzName);
        assert.equal(existsSync(tgzPath), true, `packed tarball missing: ${tgzPath}`);
        tarballs.set(spec.name, tgzPath);

        // Verify tarball contents: has dist/, README.md, LICENSE, and zero src/*.ts or Dockerfile files
        const tarList = spawnSync("tar", ["-tzf", tgzPath], { encoding: "utf8" });
        assert.equal(tarList.status, 0, tarList.stderr);
        const entries = tarList.stdout.trim().split(/\r?\n/);
        assert.ok(entries.some((e) => e.endsWith("/LICENSE")), `${spec.name} tarball must contain LICENSE`);
        assert.ok(entries.some((e) => e.endsWith("/README.md")), `${spec.name} tarball must contain README.md`);
        assert.ok(entries.some((e) => e.includes("/dist/") && e.endsWith(".js")), `${spec.name} tarball must contain compiled dist/*.js`);
        assert.equal(entries.some((e) => e.includes("/src/")), false, `${spec.name} tarball must not ship raw src/`);
        assert.equal(entries.some((e) => /Dockerfile/i.test(e)), false, `${spec.name} tarball must not ship Dockerfiles`);
      }

      // Verify reference non-root Dockerfile exists in-repo and drops root
      const dockerfilePath = new URL("docker/verifier-agent.Dockerfile", repoRoot);
      assert.equal(existsSync(dockerfilePath), true, "docker/verifier-agent.Dockerfile must exist");
      const dockerfile = readFileSync(dockerfilePath, "utf8");
      const dockerfileCode = dockerfile
        .split(/\r?\n/)
        .filter((line) => !line.trim().startsWith("#"))
        .join("\n");
      assert.match(dockerfileCode, /^FROM node:24-slim/m);
      assert.match(dockerfileCode, /^USER node$/m);
      assert.equal(/chromium|playwright/i.test(dockerfileCode), false, "agent container must not bundle Chromium");

      // 2. Install ONLY the unscoped `fieldstation` wrapper directly (transitively pulling @fieldstationsh/* via overrides)
      const tgzSpec = (name: string) => `file:${relative(installDir, tarballs.get(name)!).replace(/\\/g, "/")}`;
      writeFileSync(
        join(installDir, "package.json"),
        JSON.stringify(
          {
            name: "fieldstation-tarball-smoke",
            private: true,
            dependencies: {
              fieldstation: tgzSpec("fieldstation"),
            },
            overrides: {
              "@fieldstationsh/core": tgzSpec("@fieldstationsh/core"),
              "@fieldstationsh/github": tgzSpec("@fieldstationsh/github"),
              "@fieldstationsh/verifier": tgzSpec("@fieldstationsh/verifier"),
              "@fieldstationsh/cli": tgzSpec("@fieldstationsh/cli"),
            },
          },
          null,
          2,
        ),
      );

      const installRes = spawnSync(
        "npm",
        ["install", "--offline", "--no-audit", "--no-fund", "--ignore-scripts"],
        { cwd: installDir, encoding: "utf8", env: hermeticNpmEnv, shell: WIN32_SHELL },
      );
      assert.equal(installRes.status, 0, `npm install failed: ${installRes.stderr}\n${installRes.stdout}`);

      const binDir = join(installDir, "node_modules", ".bin");
      const smokeExecEnv: Record<string, string | undefined> = { ...hermeticNpmEnv };
      const existingPath = smokeExecEnv.PATH ?? smokeExecEnv.Path ?? "";
      delete smokeExecEnv.Path;
      smokeExecEnv.PATH = `${binDir}${delimiter}${existingPath}`;

      // 3. Execute `npx --no-install fieldstation --help` and `npx --no-install fst --help` from node_modules/
      const helpFieldstation = spawnSync("npx", ["--no-install", "fieldstation", "--help"], {
        cwd: installDir,
        encoding: "utf8",
        env: smokeExecEnv,
        shell: WIN32_SHELL,
      });
      assert.equal(helpFieldstation.status, 0, helpFieldstation.stderr);
      assert.match(helpFieldstation.stdout, /Fieldstation \(fst\)/);
      assert.equal(/ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING/i.test(helpFieldstation.stderr), false);

      const helpFst = spawnSync("npx", ["--no-install", "fst", "--help"], {
        cwd: installDir,
        encoding: "utf8",
        env: smokeExecEnv,
        shell: WIN32_SHELL,
      });
      assert.equal(helpFst.status, 0, helpFst.stderr);
      assert.match(helpFst.stdout, /fst init/);
      assert.match(helpFst.stdout, /fst doctor/);

      const expectedVersion = (
        JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }
      ).version;
      const versionRes = spawnSync("npx", ["--no-install", "fieldstation", "--version"], {
        cwd: installDir,
        encoding: "utf8",
        env: smokeExecEnv,
        shell: WIN32_SHELL,
      });
      assert.equal(versionRes.status, 0, versionRes.stderr);
      assert.equal(versionRes.stdout.trim(), expectedVersion);

      // Verify wrapper forwards non-zero exit codes and stderr
      const badCmdRes = spawnSync("npx", ["--no-install", "fieldstation", "not-a-real-cmd"], {
        cwd: installDir,
        encoding: "utf8",
        env: smokeExecEnv,
        shell: WIN32_SHELL,
      });
      assert.equal(badCmdRes.status, 1);
      assert.match(badCmdRes.stderr, /Unknown command/);

      // 4. Execute headless `fst init` and `fst doctor --ci` from the installed node_modules/.bin
      const initRes = spawnSync(
        join(binDir, "fieldstation"),
        ["init", "--yes", "--with-workflow", "--gitignore", "--json"],
        { cwd: workRepo, encoding: "utf8", env: smokeExecEnv, shell: WIN32_SHELL },
      );
      assert.equal(initRes.status, 0, initRes.stderr);
      const initJson = JSON.parse(initRes.stdout) as { schema: string; detectedCategories: string[] };
      assert.equal(initJson.schema, "fieldstation-init/1");
      assert.ok(initJson.detectedCategories.includes("auth"));
      assert.equal(readFieldstationConfig(join(workRepo, ".fieldstation.json")).version, "1");

      const doctorRes = spawnSync(join(binDir, "fst"), ["doctor", "--ci", "--json"], {
        cwd: workRepo,
        encoding: "utf8",
        env: smokeExecEnv,
        shell: WIN32_SHELL,
      });
      assert.equal(doctorRes.status, 0, doctorRes.stderr);
      const doctorJson = JSON.parse(doctorRes.stdout) as { schema: string; mode: string; ok: boolean };
      assert.equal(doctorJson.schema, "fieldstation-doctor/1");
      assert.equal(doctorJson.mode, "ci");
      assert.equal(doctorJson.ok, true);

      // 5. Execute headless `fst brief` against a seeded ledger from installed node_modules/
      await seedMinimalTenant(seededTenant);
      const briefRes = spawnSync(
        join(binDir, "fst"),
        ["brief", "acme/shop#1", "--tenant", seededTenant, "--json"],
        { cwd: installDir, encoding: "utf8", env: smokeExecEnv, shell: WIN32_SHELL },
      );
      assert.equal(briefRes.status, 0, briefRes.stderr);
      const briefJson = JSON.parse(briefRes.stdout) as { schema: string; pr: string; state: string };
      assert.equal(briefJson.schema, "fieldstation-brief/1");
      assert.equal(briefJson.pr, "acme/shop#1");
      assert.equal(briefJson.state, "open");

      // 6. Runtime DAG check: `fst doctor --ci` and `fst brief` still succeed even if @fieldstationsh/verifier is removed from node_modules/
      rmSync(join(installDir, "node_modules", "@fieldstationsh", "verifier"), { recursive: true, force: true });
      const doctorNoVerifier = spawnSync(join(binDir, "fst"), ["doctor", "--ci", "--json"], {
        cwd: workRepo,
        encoding: "utf8",
        env: smokeExecEnv,
        shell: WIN32_SHELL,
      });
      assert.equal(doctorNoVerifier.status, 0, doctorNoVerifier.stderr);
      const briefNoVerifier = spawnSync(
        join(binDir, "fst"),
        ["brief", "acme/shop#1", "--tenant", seededTenant, "--json"],
        { cwd: installDir, encoding: "utf8", env: smokeExecEnv, shell: WIN32_SHELL },
      );
      assert.equal(briefNoVerifier.status, 0, briefNoVerifier.stderr);
    } finally {
      rmSync(smokeRoot, { recursive: true, force: true });
    }
  });
});
