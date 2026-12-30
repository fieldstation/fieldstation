// Zero-friction repository onboarding (`fst init`).
//
// Scaffolds a validated, zero-secret, zero-PII `.fieldstation.json` with
// starter risk policies matched to detected high-risk paths in the repository,
// plus optional fork-safe `.github/workflows/fieldstation.yml` (`--with-workflow`
// or `--workflow-only`) and `.gitignore` entry (`--gitignore`).
//
// Stays 100% verifier-free: never imports `@fieldstationsh/verifier` (AGENTS.md DAG).

import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative, resolve, sep } from "node:path";

import {
  containsPersonalData,
  containsSecret,
  parseFieldstationConfig,
  type ConfigPolicy,
  type LocalVerifyProfile,
} from "@fieldstationsh/github";

import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_INIT_SCHEMA = "fieldstation-init/1" as const;

function readDefaultWorkflowRef(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version?: unknown };
    if (typeof pkg.version === "string" && /^\d+\.\d+\.\d+/.test(pkg.version)) {
      return `v${pkg.version}`;
    }
  } catch {
    // Fall back below.
  }
  return "v0.3.0";
}

export const DEFAULT_WORKFLOW_REF: string = readDefaultWorkflowRef();

const WORKFLOW_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
const GLOB_DISALLOWED_CHARS = /[\[\]!{}?\\]/;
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
  readonly workflowOnly: boolean;
  readonly withPrTemplate: boolean;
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
    readonly claims?: {
      readonly places: readonly ("pr-body")[];
      readonly checkboxes: readonly string[];
      readonly grammar: "claims-table-1";
    };
  } | null;
}

function safeDisplayArg(raw: string): string {
  return containsSecret(raw) || containsPersonalData(raw) ? "<redacted>" : raw;
}

function validateWorkflowRef(raw: string): string {
  if (!WORKFLOW_REF_PATTERN.test(raw) || raw.includes("..")) {
    throw new Error(
      `Invalid --workflow-ref ${JSON.stringify(safeDisplayArg(raw))}; expected a release tag or commit SHA`,
    );
  }
  return raw;
}

export function parseInitCommand(argv: readonly string[]): InitCommandArgs | { readonly error: string } {
  let withWorkflow = false;
  let workflowOnly = false;
  let withPrTemplate = false;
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
    } else if (arg === "--workflow-only") {
      if (workflowOnly) return { error: "Duplicate flag: --workflow-only" };
      workflowOnly = true;
    } else if (arg === "--with-pr-template") {
      if (withPrTemplate) return { error: "Duplicate flag: --with-pr-template" };
      withPrTemplate = true;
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
        return { error: `Flag --workflow-ref requires a value (e.g. ${DEFAULT_WORKFLOW_REF})` };
      }
      try {
        workflowRef = validateWorkflowRef(val);
      } catch (e) {
        return { error: e instanceof Error ? e.message : String(e) };
      }
    } else {
      return { error: `Unknown argument for fst init: ${safeDisplayArg(arg)}` };
    }
  }

  if (withWorkflow && workflowOnly) {
    return { error: "Cannot combine --with-workflow and --workflow-only; choose one" };
  }
  if (workflowRef !== undefined && !withWorkflow && !workflowOnly) {
    return { error: "--workflow-ref requires --with-workflow or --workflow-only" };
  }

  return {
    withWorkflow,
    workflowOnly,
    withPrTemplate,
    gitignore,
    yes,
    dryRun,
    force,
    workflowRef: workflowRef ?? DEFAULT_WORKFLOW_REF,
    json,
  };
}

function hasIgnoredDirSegment(filePath: string): boolean {
  const segments = filePath.split("/");
  return segments.slice(0, -1).some((seg) => IGNORED_DIRS.has(seg));
}

function defaultListRepoFiles(cwd: string): readonly string[] {
  try {
    const out = execFileSync(
      "git",
      ["-c", "core.quotepath=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
      {
        cwd,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 5_000,
      },
    );
    const files = out
      .split("\0")
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .map((line) => line.replace(/\\/g, "/"))
      .filter((line) => !hasIgnoredDirSegment(line));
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

/** Walks up past segments with glob-disallowed characters (e.g. Next.js `[...nextauth]`, SvelteKit `[id]`). */
function nearestGlobSafeDirectory(dirPath: string): string | null {
  const segments = dirPath.split("/").filter((s) => s.length > 0 && s !== ".");
  const safe: string[] = [];
  for (const seg of segments) {
    if (GLOB_DISALLOWED_CHARS.test(seg)) break;
    safe.push(seg);
  }
  return safe.length > 0 ? safe.join("/") : null;
}

function collapseToSafeGlobs(
  matchedFiles: readonly string[],
  dirMatchesCategory: (dirSegment: string) => boolean,
  maxGlobs = 8,
): readonly string[] {
  const dirs = new Set<string>();
  const specificFiles = new Set<string>();

  for (const raw of matchedFiles) {
    if (containsSecret(raw) || containsPersonalData(raw)) continue;
    const file = raw.replace(/^\/+/, "");
    const dir = posix.dirname(file);

    if (dir === "." || dir === "") {
      if (!GLOB_DISALLOWED_CHARS.test(file)) {
        specificFiles.add(file);
      }
      continue;
    }

    const dirSegments = dir.split("/");
    const matchedDirIdx = dirSegments.findIndex((seg) => dirMatchesCategory(seg));
    if (matchedDirIdx >= 0) {
      // A directory segment itself matches the category (e.g. `src/auth/login.ts` or `app/api/auth/[...nextauth]/route.ts`).
      const targetDir = dirSegments.slice(0, matchedDirIdx + 1).join("/");
      const safeDir = nearestGlobSafeDirectory(targetDir);
      if (safeDir !== null) {
        dirs.add(safeDir);
      }
    } else if (!GLOB_DISALLOWED_CHARS.test(file)) {
      // Only the filename matched (e.g. `src/auth.ts`, `docs/security.md`); keep the exact file rather than broadening `src/**`.
      specificFiles.add(file);
    } else {
      const safeDir = nearestGlobSafeDirectory(dir);
      if (safeDir !== null) {
        dirs.add(safeDir);
      }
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

  // Drop specific files already covered by an included directory glob.
  const remainingFiles = [...specificFiles]
    .sort()
    .filter((f) => !minimalDirs.some((parent) => f.startsWith(`${parent}/`)));

  return [...minimalDirs.map((d) => `${d}/**`), ...remainingFiles].slice(0, maxGlobs);
}

interface CategorySpec {
  readonly category: string;
  readonly id: string;
  readonly risk: ConfigPolicy["risk"];
  readonly depth: NonNullable<ConfigPolicy["depth"]>;
  readonly text: string;
  readonly guidance: string;
  readonly matches: (file: string) => boolean;
  readonly dirMatches: (segment: string) => boolean;
}

const AUTH_DIR_RE = /^(?:auth|authentication|login|oauth|sso|session|sessions|rbac|permissions|access-control|security|iam|identity)$/i;
const BILLING_DIR_RE = /^(?:billing|checkout|payment|payments|stripe|subscription|subscriptions|invoice|invoices|pricing|cart)$/i;
const MIGRATION_DIR_RE = /^(?:migrations?|prisma|drizzle|db|database)$/i;
const CI_DIR_RE = /^(?:workflows|infra|terraform|k8s|helm)$/i;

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
    dirMatches: (seg) => AUTH_DIR_RE.test(seg),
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
    dirMatches: (seg) => BILLING_DIR_RE.test(seg),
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
    dirMatches: (seg) => MIGRATION_DIR_RE.test(seg),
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
    dirMatches: (seg) => CI_DIR_RE.test(seg),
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
  options: { readonly cwd: string; readonly withWorkflow: boolean; readonly withPrTemplate?: boolean },
): {
  readonly config: {
    readonly version: string;
    readonly profiles: Readonly<Record<string, LocalVerifyProfile>>;
    readonly policies: readonly ConfigPolicy[];
    readonly claims?: {
      readonly places: readonly ("pr-body")[];
      readonly checkboxes: readonly string[];
      readonly grammar: "claims-table-1";
    };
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
    const globs = collapseToSafeGlobs(matched, spec.dirMatches);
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
    ...(options.withPrTemplate === true
      ? {
          claims: {
            places: ["pr-body" as const],
            checkboxes: [] as const,
            grammar: "claims-table-1" as const,
          },
        }
      : {}),
  };

  // Validate against the canonical `.fieldstation.json` schema (enforces zero secrets & zero PII).
  parseFieldstationConfig(rawConfig);

  return { config: rawConfig, detectedCategories };
}

/**
 * Generates a clean, zero-PII `.github/pull_request_template.md` containing a
 * `claims-table-1`-compliant `## Claims` table parsed by `@fieldstationsh/core`.
 */
export function buildStarterPrTemplate(): string {
  return [
    "## Summary",
    "",
    "<!-- Describe what changed and why. Do not paste secrets, tokens, or personal emails. -->",
    "",
    "## Claims",
    "",
    "<!--",
    "Fieldstation reads this table under the `claims-table-1` grammar.",
    "- Outcome: `pass`, `fail`, or `not assessed`",
    "- Revision: 7-40 hex commit SHA, `uncommitted`, `unknown`, or `-`",
    "- Basis: `approved-trusted-check-result`, `artifact-with-claim`, `assertion-only`, `none`, or `other`",
    "Claims never waive obligations or count as human approval; they are compared against recorded evidence.",
    "-->",
    "| Claim | Outcome | How shown | Revision | Basis |",
    "| --- | --- | --- | --- | --- |",
    "| Core behavior and edge cases verified | not assessed | Link to CI run, test output, or local verification | - | none |",
    "",
  ].join("\n");
}

/**
 * Generates a fork-safe GitHub Actions workflow pinned to a Fieldstation release tag.
 * Always checks out the trusted base branch (`ref: ${{ github.event.pull_request.base.ref }}`)
 * and contains zero shell interpolation (`run:` blocks).
 */
export function buildStarterWorkflow(workflowRef: string = DEFAULT_WORKFLOW_REF): string {
  const checkedRef = validateWorkflowRef(workflowRef);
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
    `        uses: fieldstation/fieldstation@${checkedRef}`,
    "        with:",
    "          github-token: ${{ secrets.GITHUB_TOKEN }}",
    "",
  ].join("\n");
}

/**
 * Inspects a repo-relative target path without following symlinks (catching dangling symlinks too).
 * Throws if any segment along the path is a symlink or escapes `cwd`.
 */
function inspectRepoTarget(cwd: string, relPath: string): { readonly exists: boolean; readonly absPath: string } {
  const realCwd = realpathSync(cwd);
  const segments = relPath.split("/").filter((s) => s.length > 0);
  let cur = realCwd;
  let exists = true;

  for (const seg of segments) {
    cur = join(cur, seg);
    let stat;
    try {
      stat = lstatSync(cur);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") {
        exists = false;
        break;
      }
      throw e;
    }
    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlink at ${relPath}`);
    }
  }

  const absPath = resolve(realCwd, relPath);
  const relFromRoot = relative(realCwd, absPath);
  if (relFromRoot.startsWith("..") || relFromRoot.includes(`${sep}..${sep}`)) {
    throw new Error(`Refusing path outside repository root: ${relPath}`);
  }
  return { exists, absPath };
}

function planGitignoreUpdate(cwd: string): InitPlannedFile {
  const relPath = ".gitignore";
  const target = inspectRepoTarget(cwd, relPath);
  if (!target.exists) {
    return { path: relPath, action: "create", content: ".fieldstation/\n" };
  }
  const existing = readFileSync(target.absPath, "utf8");
  const lines = existing.split(/\r?\n/);
  if (lines.some((line) => /^\s*\.fieldstation\/?\s*$/.test(line))) {
    return { path: relPath, action: "unchanged" };
  }
  const sepNl = existing.length === 0 || existing.endsWith("\n") ? "" : "\n";
  return { path: relPath, action: "update", content: `${existing}${sepNl}.fieldstation/\n` };
}

export function runInitCommand(args: InitCommandArgs, runtime: CliRuntime = {}): CliResult {
  const cwd = runtime.cwd ?? process.cwd();
  const initRuntime = (runtime.initRuntime ?? {}) as InitRuntime;

  const writeConfig = !args.workflowOnly;
  const writeWorkflow = args.withWorkflow || args.workflowOnly;
  const writePrTemplate = args.withPrTemplate;
  const configRelPath = ".fieldstation.json";
  const workflowRelPath = ".github/workflows/fieldstation.yml";
  const prTemplateRelPath = ".github/pull_request_template.md";
  const prTemplateUpperRelPath = ".github/PULL_REQUEST_TEMPLATE.md";

  let configTarget: { readonly exists: boolean; readonly absPath: string } | null = null;
  let workflowTarget: { readonly exists: boolean; readonly absPath: string } | null = null;
  let prTemplateTarget: { readonly exists: boolean; readonly absPath: string } | null = null;
  let prTemplateUpperTarget: { readonly exists: boolean; readonly absPath: string } | null = null;
  let gitignorePlan: InitPlannedFile | null = null;

  try {
    if (writeConfig) {
      configTarget = inspectRepoTarget(cwd, configRelPath);
    }
    if (writeWorkflow) {
      workflowTarget = inspectRepoTarget(cwd, workflowRelPath);
    }
    if (writePrTemplate) {
      prTemplateTarget = inspectRepoTarget(cwd, prTemplateRelPath);
      if (!prTemplateTarget.exists) {
        prTemplateUpperTarget = inspectRepoTarget(cwd, prTemplateUpperRelPath);
      }
    }
    if (args.gitignore) {
      gitignorePlan = planGitignoreUpdate(cwd);
    }
  } catch (e) {
    return {
      code: 1,
      stdout: "",
      stderr: `${e instanceof Error ? e.message : String(e)}\n`,
    };
  }

  const conflicts: string[] = [];
  if (configTarget?.exists && !args.force) {
    conflicts.push(configRelPath);
  }
  if (workflowTarget?.exists && !args.force) {
    conflicts.push(workflowRelPath);
  }
  if (prTemplateTarget?.exists && !args.force) {
    conflicts.push(prTemplateRelPath);
  }
  if (prTemplateUpperTarget?.exists) {
    // Refuse creating a lowercase sibling alongside an existing uppercase PR template (prevents case-collisions on Linux -> macOS/Windows).
    conflicts.push(prTemplateUpperRelPath);
  }
  if (conflicts.length > 0) {
    const tip =
      conflicts.length === 1 && conflicts[0] === configRelPath && args.withWorkflow
        ? " Re-run with --workflow-only to scaffold only the workflow, or --force to overwrite."
        : " Re-run with --force to overwrite.";
    return {
      code: 1,
      stdout: "",
      stderr: `Refusing to overwrite existing file(s): ${conflicts.join(", ")}.${tip}\n`,
    };
  }

  let config: InitJsonOutput["config"] = null;
  let detectedCategories: readonly string[] = [];
  const planned: InitPlannedFile[] = [];

  if (writeConfig) {
    try {
      const files = (initRuntime.listRepoFiles ?? defaultListRepoFiles)(cwd);
      const built = buildStarterConfig(files, {
        cwd,
        withWorkflow: writeWorkflow,
        withPrTemplate: writePrTemplate,
      });
      config = built.config;
      detectedCategories = built.detectedCategories;
    } catch (e) {
      return {
        code: 1,
        stdout: "",
        stderr: `Failed to generate .fieldstation.json: ${e instanceof Error ? e.message : String(e)}\n`,
      };
    }

    planned.push({
      path: configRelPath,
      action: configTarget!.exists ? "overwrite" : "create",
      content: `${JSON.stringify(config, null, 2)}\n`,
    });
  }

  if (writeWorkflow) {
    planned.push({
      path: workflowRelPath,
      action: workflowTarget!.exists ? "overwrite" : "create",
      content: buildStarterWorkflow(args.workflowRef),
    });
  }

  if (writePrTemplate) {
    planned.push({
      path: prTemplateRelPath,
      action: prTemplateTarget!.exists ? "overwrite" : "create",
      content: buildStarterPrTemplate(),
    });
  }

  if (gitignorePlan !== null) {
    planned.push(gitignorePlan);
  }

  if (!args.dryRun) {
    try {
      const realCwd = realpathSync(cwd);
      for (const item of planned) {
        if (item.action === "unchanged" || item.content === undefined) continue;
        const checked = inspectRepoTarget(realCwd, item.path);
        mkdirSync(dirname(checked.absPath), { recursive: true });
        const realParent = realpathSync(dirname(checked.absPath));
        const relParent = relative(realCwd, realParent);
        if (relParent.startsWith("..")) {
          return {
            code: 1,
            stdout: "",
            stderr: `Refusing to write outside repository root: ${item.path}\n`,
          };
        }
        writeFileSync(checked.absPath, item.content, "utf8");
      }
    } catch (e) {
      return {
        code: 1,
        stdout: "",
        stderr: `Failed to write initialized files: ${e instanceof Error ? e.message : String(e)}\n`,
      };
    }
  }

  if (args.json) {
    const payload: InitJsonOutput = {
      schema: AGENT_INIT_SCHEMA,
      dryRun: args.dryRun,
      files: planned.map(({ path, action }) => ({ path, action })),
      detectedCategories,
      workflowRef: writeWorkflow ? args.workflowRef : null,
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
  if (config !== null) {
    lines.push("");
    lines.push(`Starter policies (${config.policies.length}):`);
    for (const p of config.policies) {
      lines.push(`  - ${p.id} [${p.risk}]: ${p.paths.join(", ")}`);
    }
  }
  lines.push("");
  lines.push("Next steps:");
  if (config !== null) {
    lines.push("  1. Review .fieldstation.json and tune high-risk path globs (never add secrets or emails).");
    lines.push("  2. Run `fst doctor` to verify your local and CI environment.");
    if (!writeWorkflow) {
      lines.push("  3. Run `fst init --workflow-only` to add `.github/workflows/fieldstation.yml` without overwriting `.fieldstation.json`.");
    }
  } else {
    const toCommit = [
      ...(writeWorkflow ? ["`.github/workflows/fieldstation.yml`"] : []),
      ...(writePrTemplate ? ["`.github/pull_request_template.md`"] : []),
    ];
    lines.push(`  1. Commit ${toCommit.join(" and ")} to your default branch.`);
    if (writePrTemplate) {
      lines.push("  2. Ensure `.fieldstation.json` includes `claims: { places: [\"pr-body\"], grammar: \"claims-table-1\", checkboxes: [] }`.");
      lines.push("  3. Run `fst doctor --ci` to verify CI prerequisites.");
    } else {
      lines.push("  2. Run `fst doctor --ci` to verify CI prerequisites.");
    }
  }

  return {
    code: 0,
    stdout: `${lines.join("\n")}\n`,
    stderr: "",
  };
}
