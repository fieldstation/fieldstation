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
