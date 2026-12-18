export type OutputTier = "human" | "agent" | "full";

export function parseOutputTier(argv: readonly string[]): OutputTier {
  if (argv.includes("--json")) return "agent";
  if (argv.includes("--full")) return "full";
  return "human";
}

const MENTION_IN_PROSE = /(?<![A-Za-z0-9])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?)/g;

function isEscaped(text: string, index: number): boolean {
  let backslashes = 0;
  for (let k = index - 1; k >= 0 && text[k] === "\\"; k--) backslashes++;
  return backslashes % 2 === 1;
}

/**
 * Replaces bare GitHub `@username` (and `@app[bot]`) mentions outside Markdown
 * inline code spans with backticked logins (`username`) so published PR briefs
 * and comments never trigger unintended notification pings, while preserving
 * email addresses and existing inline code spans intact.
 */
export function sanitizeGitHubMentions(markdown: string): string {
  const out: string[] = [];
  let i = 0;
  let proseStart = 0;

  const flushProse = (end: number, precededByCode: boolean, followedByCode: boolean) => {
    if (end <= proseStart) return;
    let segment = markdown.slice(proseStart, end);
    if (precededByCode && segment.startsWith("@")) {
      // Avoid merging closing backtick of a code span with the new opening backtick (`x``victim`).
      segment = segment.replace(
        /^@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?)/,
        " `$1`",
      );
    }
    const replaced = segment.replace(MENTION_IN_PROSE, "`$1`");
    // Avoid merging a newly inserted closing backtick with an immediately following code span (`victim``x`).
    out.push(followedByCode && replaced !== segment && replaced.endsWith("`") ? `${replaced} ` : replaced);
  };

  let lastWasCode = false;
  while (i < markdown.length) {
    if (markdown[i] !== "`" || isEscaped(markdown, i)) {
      i++;
      continue;
    }
    // Count opening backtick fence length.
    let fenceEnd = i;
    while (fenceEnd < markdown.length && markdown[fenceEnd] === "`") fenceEnd++;
    const fence = markdown.slice(i, fenceEnd);

    // CommonMark code spans never cross blank lines.
    const blankMatch = /\r?\n[ \t]*\r?\n/.exec(markdown.slice(fenceEnd));
    const searchLimit = blankMatch === null ? markdown.length : fenceEnd + blankMatch.index;

    // Search for a matching closing fence of exact length `fence.length` within the block.
    let closeIdx = -1;
    let scan = fenceEnd;
    while (scan < searchLimit) {
      const hit = markdown.indexOf(fence, scan);
      if (hit === -1 || hit + fence.length > searchLimit) break;
      const beforeOk = hit === 0 || markdown[hit - 1] !== "`";
      const afterPos = hit + fence.length;
      const afterOk = afterPos >= markdown.length || markdown[afterPos] !== "`";
      if (beforeOk && afterOk) {
        closeIdx = hit;
        break;
      }
      scan = hit + 1;
    }

    if (closeIdx === -1) {
      // Unmatched backticks: treat as prose.
      i = fenceEnd;
      continue;
    }

    flushProse(i, lastWasCode, true);
    const codeEnd = closeIdx + fence.length;
    out.push(markdown.slice(i, codeEnd));
    i = codeEnd;
    proseStart = i;
    lastWasCode = true;
  }

  flushProse(markdown.length, lastWasCode, false);
  return out.join("");
}
