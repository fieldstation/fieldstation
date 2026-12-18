// Zero-friction repository onboarding (`fst init`).
//
// Scaffolds a validated, zero-secret, zero-PII `.fieldstation.json` with
// starter risk policies matched to detected high-risk paths in the repository,
// plus optional fork-safe `.github/workflows/fieldstation.yml` (`--with-workflow`)
// and `.gitignore` entry (`--gitignore`).
//
// Stays 100% verifier-free: never imports `@fieldstation/verifier` (AGENTS.md DAG).

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";

import {
  containsSecret,
  parseFieldstationConfig,
  type ConfigPolicy,
  type LocalVerifyProfile,
} from "@fieldstation/github";

import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_INIT_SCHEMA = "fieldstation-init/1" as const;
export const DEFAULT_WORKFLOW_REF = "v0.2.0" as const;

const WORKFLOW_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  ".fieldstation",
  ".fieldstation-local",
  "coverage",
  ".next",
  ".nuxt",
  "build",
  "out",
  "target",
  "vendor",
  "__pycache__",
  ".venv",
]);

export interface InitCommandArgs {
  readonly withWorkflow: boolean;
  readonly gitignore: boolean;
  readonly yes: boolean;
  readonly dryRun: boolean;
  readonly force: boolean;
  readonly workflowRef: string;
  readonly json: boolean;
}

export interface InitRuntime {
  readonly listRepoFiles?: (cwd: string) => readonly string[];
}

export interface InitPlannedFile {
  readonly path: string;
  readonly action: "create" | "overwrite" | "update" | "unchanged";
  readonly content?: string;
}

export interface InitJsonOutput {
  readonly schema: typeof AGENT_INIT_SCHEMA;
  readonly dryRun: boolean;
  readonly files: readonly { readonly path: string; readonly action: InitPlannedFile["action"] }[];
  readonly detectedCategories: readonly string[];
  readonly workflowRef: string | null;
  readonly config: {
    readonly version: string;
    readonly profiles: Readonly<Record<string, LocalVerifyProfile>>;
    readonly policies: readonly ConfigPolicy[];
  };
}

export function parseInitCommand(argv: readonly string[]): InitCommandArgs | { readonly error: string } {
  let withWorkflow = false;
  let gitignore = false;
  let yes = false;
  let dryRun = false;
  let force = false;
  let json = false;
  let workflowRef: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--with-workflow") {
      if (withWorkflow) return { error: "Duplicate flag: --with-workflow" };
      withWorkflow = true;
    } else if (arg === "--gitignore") {
      if (gitignore) return { error: "Duplicate flag: --gitignore" };
      gitignore = true;
    } else if (arg === "--yes" || arg === "-y") {
      if (yes) return { error: "Duplicate flag: --yes" };
      yes = true;
    } else if (arg === "--dry-run") {
      if (dryRun) return { error: "Duplicate flag: --dry-run" };
      dryRun = true;
    } else if (arg === "--force") {
      if (force) return { error: "Duplicate flag: --force" };
      force = true;
    } else if (arg === "--json") {
      if (json) return { error: "Duplicate flag: --json" };
      json = true;
    } else if (arg === "--workflow-ref") {
      if (workflowRef !== undefined) return { error: "Duplicate flag: --workflow-ref" };
      const val = argv[++i];
      if (val === undefined || val.startsWith("--")) {
        return { error: "Flag --workflow-ref requires a value (e.g. v0.2.0)" };
      }
      if (!WORKFLOW_REF_PATTERN.test(val) || val.includes("..")) {
        return {
          error: `Invalid --workflow-ref ${JSON.stringify(val)}; expected a release tag or commit SHA`,
        };
      }
      workflowRef = val;
    } else {
      return { error: `Unknown argument for fst init: ${arg}` };
    }
  }

  return {
    withWorkflow,
    gitignore,
    yes,
    dryRun,
    force,
    workflowRef: workflowRef ?? DEFAULT_WORKFLOW_REF,
    json,
  };
}

function defaultListRepoFiles(cwd: string): readonly string[] {
  try {
    const out = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5_000,
    });
    const files = out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .map((line) => line.replace(/\\/g, "/"));
    if (files.length > 0) {
      return [...new Set(files)].sort();
    }
  } catch {
    // Not a git repo or git unavailable; fall back to bounded filesystem walk.
  }

  const collected: string[] = [];
  const MAX_FILES = 2_000;
  const MAX_DEPTH = 4;

  const walk = (dir: string, relPrefix: string, depth: number): void => {
    if (depth > MAX_DEPTH || collected.length >= MAX_FILES) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      if (collected.length >= MAX_FILES) break;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        const nextRel = relPrefix === "" ? entry.name : `${relPrefix}/${entry.name}`;
        walk(join(dir, entry.name), nextRel, depth + 1);
      } else if (entry.isFile()) {
        const rel = relPrefix === "" ? entry.name : `${relPrefix}/${entry.name}`;
        collected.push(rel);
      }
    }
  };

  walk(cwd, "", 0);
  return collected;
}

function collapseToDirectoryGlobs(matchedFiles: readonly string[], maxGlobs = 5): readonly string[] {
  const dirs = new Set<string>();
  const rootFiles = new Set<string>();

  for (const raw of matchedFiles) {
    if (containsSecret(raw)) continue;
    const file = raw.replace(/^\/+/, "");
    const dir = posix.dirname(file);
    if (dir === "." || dir === "") {
      rootFiles.add(file);
    } else {
      dirs.add(dir);
    }
  }

  // Collapse nested subdirectories when a parent directory is already included.
  const sortedDirs = [...dirs].sort();
  const minimalDirs: string[] = [];
  for (const dir of sortedDirs) {
    if (minimalDirs.some((parent) => dir === parent || dir.startsWith(`${parent}/`))) {
      continue;
    }
    minimalDirs.push(dir);
  }

  const globs = [
    ...minimalDirs.map((d) => `${d}/**`),
    ...[...rootFiles].sort(),
  ];
  return globs.slice(0, maxGlobs);
}

interface CategorySpec {
  readonly category: string;
  readonly id: string;
  readonly risk: ConfigPolicy["risk"];
  readonly depth: NonNullable<ConfigPolicy["depth"]>;
  readonly text: string;
  readonly guidance: string;
  readonly matches: (file: string) => boolean;
}

const HIGH_RISK_CATEGORIES: readonly CategorySpec[] = [
  {
    category: "auth",
    id: "auth-and-access",
    risk: "high",
    depth: "deep",
    text: "Authentication, session, and access-control changes require independent verification on the exact PR head commit.",
    guidance: "Verify login, logout, token/cookie isolation, and unauthorized access denial.",
    matches: (file) =>
      /(?:^|\/)(?:auth|authentication|login|oauth|sso|session|sessions|rbac|permissions|access-control|security|iam|identity)(?:\/|[._-]|$)/i.test(
        file,
      ),
  },
  {
    category: "billing",
    id: "billing-and-checkout",
    risk: "high",
    depth: "deep",
    text: "Billing, payment, and checkout changes require behavioral verification on the exact PR head commit.",
    guidance: "Verify totals, discounts, error handling, and idempotency before approval.",
    matches: (file) =>
      /(?:^|\/)(?:billing|checkout|payment|payments|stripe|subscription|subscriptions|invoice|invoices|pricing|cart)(?:\/|[._-]|$)/i.test(
        file,
      ),
  },
  {
    category: "migrations",
    id: "database-migrations",
    risk: "high",
    depth: "standard",
    text: "Database schema and migration changes require explicit review and verification before merge.",
    guidance: "Confirm backwards compatibility, rollback safety, and lock impact.",
    matches: (file) =>
      /(?:^|\/)(?:migrations?|prisma|drizzle)(?:\/|$)/i.test(file) ||
      /(?:^|\/)(?:db|database)\/.*\.(?:sql|prisma)$/i.test(file) ||
      /schema\.prisma$/i.test(file),
  },
  {
    category: "ci",
    id: "ci-and-workflows",
    risk: "high",
    depth: "standard",
    text: "CI workflow, action, and deployment changes must remain fork-safe, least-privilege, and free of shell interpolation.",
    guidance: "Verify permissions, trusted base-ref checkout, pinned refs, and secret handling.",
    matches: (file) =>
      file.startsWith(".github/workflows/") ||
      file === "action.yml" ||
      file === "action.yaml" ||
      /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i.test(file) ||
      /(?:^|\/)(?:infra|terraform|k8s|helm)\//i.test(file),
  },
];

function detectLocalPreviewPort(cwd: string): number {
  const pkgPath = join(cwd, "package.json");
  if (!existsSync(pkgPath)) return 3000;
  try {
    const raw = JSON.parse(readFileSync(pkgPath, "utf8")) as {
      scripts?: Record<string, unknown>;
      dependencies?: Record<string, unknown>;
      devDependencies?: Record<string, unknown>;
    };
    const deps = { ...raw.dependencies, ...raw.devDependencies };
    const scriptsText = Object.values(raw.scripts ?? {})
      .filter((v): v is string => typeof v === "string")
      .join(" ");
    if ("vite" in deps || /\bvite\b/.test(scriptsText)) return 5173;
    if ("astro" in deps || /\bastro\b/.test(scriptsText)) return 4321;
    if ("next" in deps || /\bnext\b/.test(scriptsText)) return 3000;
  } catch {
    // Ignore unreadable or non-standard package.json.
  }
  return 3000;
}

export function buildStarterConfig(
  files: readonly string[],
  options: { readonly cwd: string; readonly withWorkflow: boolean },
): {
  readonly config: {
    readonly version: string;
    readonly profiles: Readonly<Record<string, LocalVerifyProfile>>;
    readonly policies: readonly ConfigPolicy[];
  };
  readonly detectedCategories: readonly string[];
} {
  const policies: ConfigPolicy[] = [];
  const detectedCategories: string[] = [];

  const effectiveFiles = options.withWorkflow
    ? [...new Set([...files, ".github/workflows/fieldstation.yml"])].sort()
    : files;

  for (const spec of HIGH_RISK_CATEGORIES) {
    const matched = effectiveFiles.filter((f) => spec.matches(f));
    if (matched.length === 0) continue;
    const globs = collapseToDirectoryGlobs(matched);
    if (globs.length === 0) continue;
    detectedCategories.push(spec.category);
    policies.push({
      id: spec.id,
      version: "1",
      risk: spec.risk,
      paths: globs,
      depth: spec.depth,
      text: spec.text,
      guidance: spec.guidance,
    });
  }

  if (policies.length === 0) {
    const hasSrc = effectiveFiles.some((f) => f.startsWith("src/"));
    const hasPackages = effectiveFiles.some((f) => f.startsWith("packages/"));
    if (hasSrc) {
      policies.push({
        id: "core-application-changes",
        version: "1",
        risk: "standard",
        paths: ["src/**"],
        depth: "standard",
        text: "Application source changes require verification on the exact PR head commit.",
        guidance: "Confirm automated checks and targeted manual verification match the head SHA.",
      });
    } else if (hasPackages) {
      policies.push({
        id: "core-package-changes",
        version: "1",
        risk: "standard",
        paths: ["packages/**"],
        depth: "standard",
        text: "Workspace package changes require verification on the exact PR head commit.",
        guidance: "Confirm tests and behavioral checks match the head SHA before approval.",
      });
    } else {
      policies.push({
        id: "ci-and-workflows",
        version: "1",
        risk: "high",
        paths: [".github/workflows/**"],
        depth: "standard",
        text: "CI workflow changes must remain fork-safe, least-privilege, and free of shell interpolation.",
        guidance: "Verify permissions, trusted base-ref checkout, and pinned action refs.",
      });
    }
  }

  const port = detectLocalPreviewPort(options.cwd);
  const rawConfig = {
    version: "1",
    profiles: {
      local: {
        origin: `http://127.0.0.1:${port}`,
        depth: "standard" as const,
        buildMetaTag: "fieldstation-build",
      },
    },
    policies,
  };

  // Validate against the canonical `.fieldstation.json` schema (enforces zero secrets & zero PII).
  parseFieldstationConfig(rawConfig);

  return { config: rawConfig, detectedCategories };
}

/**
 * Generates a fork-safe GitHub Actions workflow pinned to a Fieldstation release tag.
 * Always checks out the trusted base branch (`ref: ${{ github.event.pull_request.base.ref }}`)
 * and contains zero shell interpolation (`run:` blocks).
 */
export function buildStarterWorkflow(workflowRef: string = DEFAULT_WORKFLOW_REF): string {
  return [
    "name: Fieldstation PR Brief",
    "",
    "on:",
    "  pull_request:",
    "  pull_request_review:",
    "    types: [submitted, dismissed]",
    "",
    "concurrency:",
    "  group: fieldstation-pr-${{ github.event.pull_request.number }}",
    "  cancel-in-progress: true",
    "",
    "permissions:",
    "  contents: read",
    "",
    "jobs:",
    "  fieldstation-brief:",
    "    name: Fieldstation PR Referee & Brief",
    "    runs-on: ubuntu-latest",
    "    permissions:",
    "      actions: read",
    "      checks: read",
    "      contents: read",
    "      issues: read",
    "      pull-requests: write",
    "      statuses: write",
    "    steps:",
    "      - name: Checkout trusted base branch",
    "        uses: actions/checkout@v4",
    "        with:",
    "          ref: ${{ github.event.pull_request.base.ref }}",
    "          persist-credentials: false",
    "",
    "      - name: Run Fieldstation PR Referee & Brief",
    `        uses: fieldstation/fieldstation@${workflowRef}`,
    "        with:",
    "          github-token: ${{ secrets.GITHUB_TOKEN }}",
    "",
  ].join("\n");
}

function planGitignoreUpdate(cwd: string): InitPlannedFile {
  const relPath = ".gitignore";
  const absPath = join(cwd, relPath);
  if (!existsSync(absPath)) {
    return { path: relPath, action: "create", content: ".fieldstation/\n" };
  }
  const existing = readFileSync(absPath, "utf8");
  const lines = existing.split(/\r?\n/);
  if (lines.some((line) => /^\s*\.fieldstation\/?\s*$/.test(line))) {
    return { path: relPath, action: "unchanged" };
  }
  const sep = existing.length === 0 || existing.endsWith("\n") ? "" : "\n";
  return { path: relPath, action: "update", content: `${existing}${sep}.fieldstation/\n` };
}

export function runInitCommand(args: InitCommandArgs, runtime: CliRuntime = {}): CliResult {
  const cwd = runtime.cwd ?? process.cwd();
  const initRuntime = (runtime.initRuntime ?? {}) as InitRuntime;

  const configRelPath = ".fieldstation.json";
  const configAbsPath = join(cwd, configRelPath);
  const workflowRelPath = ".github/workflows/fieldstation.yml";
  const workflowAbsPath = join(cwd, workflowRelPath);

  const conflicts: string[] = [];
  if (existsSync(configAbsPath) && !args.force) {
    conflicts.push(configRelPath);
  }
  if (args.withWorkflow && existsSync(workflowAbsPath) && !args.force) {
    conflicts.push(workflowRelPath);
  }
  if (conflicts.length > 0) {
    return {
      code: 1,
      stdout: "",
      stderr: `Refusing to overwrite existing file(s): ${conflicts.join(", ")}. Re-run with --force to overwrite.\n`,
    };
  }

  const files = (initRuntime.listRepoFiles ?? defaultListRepoFiles)(cwd);
  const { config, detectedCategories } = buildStarterConfig(files, {
    cwd,
    withWorkflow: args.withWorkflow,
  });

  const planned: InitPlannedFile[] = [
    {
      path: configRelPath,
      action: existsSync(configAbsPath) ? "overwrite" : "create",
      content: `${JSON.stringify(config, null, 2)}\n`,
    },
  ];

  if (args.withWorkflow) {
    planned.push({
      path: workflowRelPath,
      action: existsSync(workflowAbsPath) ? "overwrite" : "create",
      content: buildStarterWorkflow(args.workflowRef),
    });
  }

  if (args.gitignore) {
    planned.push(planGitignoreUpdate(cwd));
  }

  if (!args.dryRun) {
    for (const item of planned) {
      if (item.action === "unchanged" || item.content === undefined) continue;
      const target = join(cwd, item.path);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, item.content, "utf8");
    }
  }

  if (args.json) {
    const payload: InitJsonOutput = {
      schema: AGENT_INIT_SCHEMA,
      dryRun: args.dryRun,
      files: planned.map(({ path, action }) => ({ path, action })),
      detectedCategories,
      workflowRef: args.withWorkflow ? args.workflowRef : null,
      config,
    };
    return {
      code: 0,
      stdout: `${JSON.stringify(payload, null, 2)}\n`,
      stderr: "",
    };
  }

  const lines: string[] = [
    args.dryRun
      ? "Fieldstation init (dry run — no files written)"
      : "Fieldstation initialized",
    "",
  ];
  for (const item of planned) {
    const label = args.dryRun ? `would ${item.action}` : item.action;
    lines.push(`  ${label.padEnd(16)} ${item.path}`);
  }
  lines.push("");
  lines.push(`Starter policies (${config.policies.length}):`);
  for (const p of config.policies) {
    lines.push(`  - ${p.id} [${p.risk}]: ${p.paths.join(", ")}`);
  }
  lines.push("");
  lines.push("Next steps:");
  lines.push("  1. Review .fieldstation.json and tune high-risk path globs (never add secrets or emails).");
  lines.push("  2. Run `fst doctor` to verify your local and CI environment.");
  if (!args.withWorkflow) {
    lines.push("  3. Run `fst init --with-workflow --force` (or add action.yml) to enable PR briefs in GitHub Actions.");
  }

  return {
    code: 0,
    stdout: `${lines.join("\n")}\n`,
    stderr: "",
  };
}
