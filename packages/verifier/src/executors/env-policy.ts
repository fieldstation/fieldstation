// Shared environment-scrubbing and model-slug validation helpers for
// first-class Fieldstation executor adapters (`claude-code`, `codex`, `gemini-cli`).

export const SAFE_MODEL_SLUG = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;

/** Sensitive host credentials ALWAYS stripped from agent environments. */
const ALWAYS_STRIPPED_EXACT = new Set([
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "GITHUB_PAT",
  "NPM_TOKEN",
  "NODE_AUTH_TOKEN",
]);

/** Returns true if an env key must never be forwarded to an agent subprocess. */
export function isAlwaysStrippedEnvKey(key: string): boolean {
  return ALWAYS_STRIPPED_EXACT.has(key) || key.startsWith("AWS_");
}

/** Baseline POSIX/runtime env vars safe to forward to host-fenced agents. */
export const BASELINE_SAFE_ENV: readonly string[] = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_CACHE_HOME",
  "XDG_RUNTIME_DIR",
];

/** Model API env keys allowed per first-class executor (used by both --restricted and --container). */
export const EXECUTOR_API_ENV_ALLOWLIST: Readonly<Record<string, readonly string[]>> = {
  "claude-code": ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR"],
  codex: ["OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_HOME"],
  "gemini-cli": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
};

/**
 * Filters host environment variables for an executor subprocess:
 * - When `restricted` is true: allowlists ONLY `BASELINE_SAFE_ENV` + `adapterAllowlist`.
 * - When `restricted` is false: strips `GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_PAT`, `AWS_*`, etc.
 * - Always merges `extra` (still enforcing `isAlwaysStrippedEnvKey`).
 */
export function filterExecutorEnv(
  source: Readonly<Record<string, string | undefined>>,
  adapterAllowlist: readonly string[],
  extra: Readonly<Record<string, string>> | undefined,
  restricted: boolean,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (restricted) {
    for (const k of [...BASELINE_SAFE_ENV, ...adapterAllowlist]) {
      if (isAlwaysStrippedEnvKey(k)) continue;
      const v = source[k];
      if (v !== undefined) out[k] = v;
    }
  } else {
    for (const [k, v] of Object.entries(source)) {
      if (v !== undefined && !isAlwaysStrippedEnvKey(k)) {
        out[k] = v;
      }
    }
  }
  for (const [k, v] of Object.entries(extra ?? {})) {
    if (!isAlwaysStrippedEnvKey(k)) out[k] = v;
  }
  return out;
}
