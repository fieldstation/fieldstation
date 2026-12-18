export type OutputTier = "human" | "agent" | "full";

export function parseOutputTier(argv: readonly string[]): OutputTier {
  if (argv.includes("--json")) return "agent";
  if (argv.includes("--full")) return "full";
  return "human";
}

/**
 * Replaces bare GitHub `@username` mentions with backticked logins (`username`)
 * so published PR briefs and comments do not trigger unintended notification pings.
 */
export function sanitizeGitHubMentions(markdown: string): string {
  return markdown.replace(/(?<![A-Za-z0-9_`])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/g, "`$1`");
}
