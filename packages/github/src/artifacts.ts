import { execFileSync } from "node:child_process";

const REPO = /^[A-Za-z0-9_-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;
const FULL_SHA = /^[0-9a-f]{40}$/;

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
}

export type GhExec = (args: readonly string[]) => {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
};

export type ArtifactPublishResult =
  | { readonly status: "published"; readonly url: string | null; readonly args: readonly string[] }
  | { readonly status: "skipped"; readonly reason: string; readonly args: readonly string[] };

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
  const trimmedName = input.name.trim();
  if (trimmedName.length === 0) {
    throw new Error("Artifact name must not be empty");
  }
  if (trimmedName.toLowerCase().includes("embedded_html")) {
    throw new Error("embedded_html PR Artifacts are disallowed by design; use Markdown (--type generic)");
  }

  const args: string[] = [
    "pr-artifact",
    "publish",
    "-R",
    input.repo,
    String(input.pr),
    `${input.markdownPath}#${trimmedName}`,
    "--type",
    "generic",
    "--commit",
    input.commitSha,
  ];

  for (const att of input.attachments ?? []) {
    const spec =
      att.altText !== undefined && att.altText.trim().length > 0
        ? `${att.filePath}#${att.altText.trim()}`
        : att.filePath;
    args.push("--attach", spec);
  }
  return args;
}

function defaultGhExec(args: readonly string[]): ReturnType<GhExec> {
  try {
    const stdout = execFileSync("gh", [...args], {
      encoding: "utf8",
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

const ARTIFACT_URL_PATTERN = /https:\/\/github\.com\/[^\s<>)"']+/;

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
  if (args.includes("embedded_html")) {
    throw new Error("embedded_html PR Artifacts are disallowed by design");
  }

  const res = execGh(args);
  if (res.status === 0) {
    const match = ARTIFACT_URL_PATTERN.exec(`${res.stdout}\n${res.stderr}`);
    return { status: "published", url: match?.[0] ?? null, args };
  }

  const combined = `${res.stderr}\n${res.stdout}`.trim();
  if (res.errorCode === "ENOENT") {
    return {
      status: "skipped",
      reason: "`gh` CLI is not installed; skipped Markdown PR Artifact upload (commit status and PR comment will still publish)",
      args,
    };
  }
  if (/unknown command\s+"?pr-artifact"?|extension.*not installed|no such command/i.test(combined)) {
    return {
      status: "skipped",
      reason: "`gh-pr-artifact` extension is not installed; skipped Markdown PR Artifact upload (commit status and PR comment will still publish)",
      args,
    };
  }
  if (/\b(?:403|404|422|501)\b|preview|not enabled|not available|not supported|feature/i.test(combined)) {
    return {
      status: "skipped",
      reason: `GitHub PR Artifacts preview is unavailable for ${input.repo} (${combined.split("\n")[0] || `exit ${res.status}`}); skipped artifact upload`,
      args,
    };
  }

  return {
    status: "skipped",
    reason: `Markdown PR Artifact upload failed (${combined.split("\n")[0] || `exit ${res.status}`}); falling back to commit status and PR comment`,
    args,
  };
}
