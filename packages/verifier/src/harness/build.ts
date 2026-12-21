// Build meta-tag inspection & mid-run deploy detection (lifted from legacy build.ts).
//
// Invariants:
// - A reading has a value ONLY when the page's final response is 2xx on an
//   allowed origin and has exactly ONE non-blank `<meta name="...">` tag.
// - Missing tags, duplicate tags, blank values, non-2xx responses, or cross-origin
//   redirects stay `unverified` (never coerced to `known`).
// - If the observed build value changes mid-run, `build_state` permanently flips
//   to `"changed"` so stale/mixed-deploy runs are surfaced honestly.

import type { BuildState } from "@fieldstationsh/core";
import { normalizeOrigin } from "./access.ts";

const FULL_SHA = /^[0-9a-f]{40}$/;

export const DEFAULT_BUILD_META_TAG = "fieldstation-build";

export interface BuildReading {
  readonly value: string | null;
  readonly reason: string | null;
}

export interface BuildObservationInput {
  readonly url: string;
  readonly status: number | null;
  readonly metaContents: readonly string[];
  readonly metaTagName: string;
  readonly allowedOrigins: readonly string[];
}

/** Evaluates one page's meta tags under strict single-tag, 2xx, same-origin rules. */
export function evaluateBuildMeta(input: BuildObservationInput): BuildReading {
  const allowed = new Set(input.allowedOrigins.map(normalizeOrigin).filter((o) => o !== "null"));
  const landed = normalizeOrigin(input.url);
  if (landed === "null" || !allowed.has(landed)) {
    return { value: null, reason: `page landed on ${landed}, outside allowed origins` };
  }
  if (input.status === null || input.status < 200 || input.status > 299) {
    return { value: null, reason: `page answered HTTP ${input.status ?? "none"}` };
  }
  if (input.metaContents.length === 0) {
    return { value: null, reason: `page has no meta tag ${input.metaTagName}` };
  }
  if (input.metaContents.length > 1) {
    return {
      value: null,
      reason: `page has ${input.metaContents.length} meta tags ${input.metaTagName}`,
    };
  }
  const value = input.metaContents[0]!;
  if (value.trim() === "") {
    return { value: null, reason: `meta tag ${input.metaTagName} is empty` };
  }
  return { value, reason: null };
}

export interface BuildStateSummary {
  readonly build_state: BuildState;
  readonly checked_sha: string | null;
  readonly pr_head_served: boolean | null;
  readonly observed_values: readonly string[];
  readonly last_reason: string | null;
}

/** Tracks build meta-tag observations across a verification run to detect mid-run deploys. */
export class BuildTracker {
  readonly metaTagName: string;
  readonly #expectedHeadSha: string | null;
  readonly #allowedOrigins: readonly string[];
  readonly #observed: string[] = [];
  #changed = false;
  #lastReason: string | null = null;

  constructor(options: {
    readonly metaTagName?: string;
    readonly expectedHeadSha: string | null;
    readonly allowedOrigins: readonly string[];
  }) {
    this.metaTagName = options.metaTagName ?? DEFAULT_BUILD_META_TAG;
    this.#expectedHeadSha = options.expectedHeadSha;
    this.#allowedOrigins = options.allowedOrigins;
  }

  record(input: {
    readonly url: string;
    readonly status: number | null;
    readonly metaContents: readonly string[];
  }): BuildReading {
    const reading = evaluateBuildMeta({
      ...input,
      metaTagName: this.metaTagName,
      allowedOrigins: this.#allowedOrigins,
    });
    this.#lastReason = reading.reason;
    if (reading.value !== null) {
      const normalized = reading.value.trim();
      const canonical = FULL_SHA.test(normalized.toLowerCase())
        ? normalized.toLowerCase()
        : normalized;
      if (this.#observed.length > 0 && this.#observed[0] !== canonical) {
        this.#changed = true;
      }
      if (!this.#observed.includes(canonical)) {
        this.#observed.push(canonical);
      }
    }
    return reading;
  }

  summary(): BuildStateSummary {
    if (this.#changed) {
      const first = this.#observed[0]!;
      const checkedSha = FULL_SHA.test(first) ? first : null;
      return {
        build_state: "changed",
        checked_sha: checkedSha,
        pr_head_served: false,
        observed_values: [...this.#observed],
        last_reason: "served build changed during run",
      };
    }
    if (this.#observed.length === 0) {
      return {
        build_state: "unverified",
        checked_sha: null,
        pr_head_served: null,
        observed_values: [],
        last_reason: this.#lastReason,
      };
    }
    const canonical = this.#observed[0]!;
    const checkedSha = FULL_SHA.test(canonical) ? canonical : null;
    const prHeadServed =
      this.#expectedHeadSha === null
        ? null
        : checkedSha !== null
          ? checkedSha === this.#expectedHeadSha
          : false;
    return {
      build_state: "known",
      checked_sha: checkedSha,
      pr_head_served: prHeadServed,
      observed_values: [...this.#observed],
      last_reason: null,
    };
  }
}
