import { execFileSync } from "node:child_process";

import { containsPersonalData, containsSecret } from "./config.ts";

const REPO = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const FULL_SHA = /^[0-9a-f]{40}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1f\x7f]/;

export interface ArtifactAttachment {
  readonly filePath: string;
  readonly altText?: string;
}

/**
 * Parameters for publishing a Markdown PR Artifact via `gh pr-artifact publish`.
 * Intentionally Markdown-only (`generic`); embedded HTML artifacts are disallowed
 * by design (see docs/architecture.md).
 */
export interface MarkdownArtifactPublish {
  readonly repo: string;
  readonly pr: number;
  readonly name: string;
  readonly markdownPath: string;
  readonly commitSha: string;
  readonly attachments?: readonly ArtifactAttachment[];
  /** Optional GitHub token passed to `gh` via `GH_TOKEN` so subprocess auth matches the caller's token. */
  readonly token?: string;
}

export type GhExec = (
  args: readonly string[],
  options?: { readonly token?: string },
) => {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
};

export type ArtifactPublishResult =
  | { readonly status: "published"; readonly url: string | null; readonly args: readonly string[] }
  | { readonly status: "skipped"; readonly reason: string; readonly args: readonly string[] };

function validateFilePath(filePath: string, label: string): string {
  if (filePath.trim().length === 0) {
    throw new Error(`${label} must not be empty`);
  }
  if (CONTROL_CHARS.test(filePath)) {
    throw new Error(`${label} must not contain control characters`);
  }
  if (filePath.includes("#")) {
    throw new Error(`${label} must not contain '#'`);
  }
  if (filePath.startsWith("-")) {
    throw new Error(`${label} must not start with '-' (use a './' prefix or absolute path)`);
  }
  return filePath;
}

function validateLabel(text: string, label: string): string {
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    throw new Error(`${label} must not be empty`);
  }
  if (CONTROL_CHARS.test(trimmed)) {
    throw new Error(`${label} must not contain control characters`);
  }
  if (trimmed.includes("#")) {
    throw new Error(`${label} must not contain '#'`);
  }
  if (containsSecret(trimmed) || containsPersonalData(trimmed)) {
    throw new Error(`${label} must not contain secrets, @-mentions, or emails`);
  }
  return trimmed;
}

export function buildPrArtifactArgs(input: MarkdownArtifactPublish): readonly string[] {
  if (!REPO.test(input.repo)) {
    throw new Error(`Invalid GitHub repo "${input.repo}"; expected owner/name`);
  }
  if (!Number.isInteger(input.pr) || input.pr <= 0) {
    throw new Error(`Invalid pull request number: ${String(input.pr)}`);
  }
  if (!FULL_SHA.test(input.commitSha)) {
    throw new Error(`commitSha must be a full 40-character lowercase hex SHA`);
  }
  const markdownPath = validateFilePath(input.markdownPath, "markdownPath");
  const trimmedName = validateLabel(input.name, "Artifact name");
  if (trimmedName.toLowerCase().includes("embedded_html") || markdownPath.toLowerCase().includes("embedded_html")) {
    throw new Error("embedded_html PR Artifacts are disallowed by design; use Markdown (--type generic)");
  }

  const args: string[] = [
    "pr-artifact",
    "publish",
    "-R",
    input.repo,
    String(input.pr),
    `${markdownPath}#${trimmedName}`,
    "--type",
    "generic",
    "--commit",
    input.commitSha,
  ];

  for (const att of input.attachments ?? []) {
    const filePath = validateFilePath(att.filePath, "Attachment filePath");
    const alt = att.altText !== undefined && att.altText.trim().length > 0 ? validateLabel(att.altText, "Attachment altText") : null;
    const spec = alt !== null ? `${filePath}#${alt}` : filePath;
    args.push("--attach", spec);
  }
  return args;
}

function defaultGhExec(args: readonly string[], options?: { readonly token?: string }): ReturnType<GhExec> {
  const env =
    options?.token !== undefined && options.token !== ""
      ? { ...process.env, GH_TOKEN: options.token }
      : process.env;
  try {
    const stdout = execFileSync("gh", [...args], {
      encoding: "utf8",
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (e) {
    const err = e as { status?: number; stdout?: string | Buffer; stderr?: string | Buffer; code?: string; message?: string };
    return {
      status: typeof err.status === "number" ? err.status : 1,
      stdout: typeof err.stdout === "string" ? err.stdout : Buffer.isBuffer(err.stdout) ? err.stdout.toString("utf8") : "",
      stderr:
        typeof err.stderr === "string"
          ? err.stderr
          : Buffer.isBuffer(err.stderr)
            ? err.stderr.toString("utf8")
            : (err.message ?? ""),
      ...(err.code !== undefined ? { errorCode: err.code } : {}),
    };
  }
}

function extractRepoArtifactUrl(stdout: string, repo: string): string | null {
  const prefix = `https://github.com/${repo}/`;
  const idx = stdout.indexOf(prefix);
  if (idx === -1) return null;
  const tail = stdout.slice(idx);
  const match = /^https:\/\/github\.com\/[^\s<>)"']+/.exec(tail);
  return match?.[0] ?? null;
}

/**
 * Publishes an additive Markdown PR Artifact via `gh pr-artifact publish`
 * (`--type generic --commit <sha>`). Never emits `embedded_html`.
 *
 * Degrades gracefully when `gh` or the `gh-pr-artifact` extension is not
 * installed or PR Artifacts preview is unavailable on the repo, returning
 * `{ status: "skipped", reason }` so callers still publish the commit status
 * and concise PR comment without failing.
 */
export function publishMarkdownPrArtifact(
  input: MarkdownArtifactPublish,
  execGh: GhExec = defaultGhExec,
): ArtifactPublishResult {
  const args = buildPrArtifactArgs(input);
  if (args.some((a) => a.toLowerCase().includes("embedded_html"))) {
    throw new Error("embedded_html PR Artifacts are disallowed by design");
  }

  const res = execGh(args, input.token !== undefined ? { token: input.token } : undefined);
  if (res.status === 0) {
    return { status: "published", url: extractRepoArtifactUrl(res.stdout, input.repo), args };
  }

  const combined = `${res.stderr}\n${res.stdout}`.trim();
  const firstLine = combined.split("\n")[0] || `exit ${res.status}`;
  if (res.errorCode === "ENOENT") {
    return {
      status: "skipped",
      reason: "`gh` CLI is not installed; skipped Markdown PR Artifact upload (commit status and PR comment will still publish)",
      args,
    };
  }
  if (/unknown command\s+"?pr-artifact"?|extension[^\n]{0,80}not installed|no such command/i.test(combined)) {
    return {
      status: "skipped",
      reason: "`gh-pr-artifact` extension is not installed; skipped Markdown PR Artifact upload (commit status and PR comment will still publish)",
      args,
    };
  }
  if (/\b(?:403|404|422|501)\b|preview|not enabled|not available|not supported|feature/i.test(combined)) {
    return {
      status: "skipped",
      reason: `GitHub PR Artifacts preview is unavailable for ${input.repo} (${firstLine}); skipped artifact upload`,
      args,
    };
  }

  return {
    status: "skipped",
    reason: `Markdown PR Artifact upload failed (${firstLine}); falling back to commit status and PR comment`,
    args,
  };
}
