// Deterministic, redacted replay frame recorder for M3 ephemeral localhost
// triage UI and 0-token deterministic retest.

import type { BuildState } from "@fieldstationsh/core";
import type { Redactor } from "./secrets.ts";

export const REPLAY_MANIFEST_SCHEMA = "fieldstation-replay/1" as const;

export type ReplayActionKind =
  | "navigate"
  | "click"
  | "type"
  | "press"
  | "snapshot"
  | "screenshot"
  | "wait";

export interface ReplayFrame {
  readonly seq: number;
  readonly at: string;
  readonly action: ReplayActionKind;
  readonly url: string;
  readonly target: string | null;
  readonly detail: string | null;
  readonly build_sha: string | null;
  readonly build_state: BuildState;
  readonly capture_sha256: string | null;
  readonly withheld_reason: string | null;
}

export interface ReplayManifest {
  readonly schema: typeof REPLAY_MANIFEST_SCHEMA;
  readonly run_id: string;
  readonly redaction_enforced: boolean;
  readonly frames: readonly ReplayFrame[];
}

export class ReplayRecorder {
  readonly #runId: string;
  readonly #redactor: Redactor;
  readonly #now: () => string;
  readonly #frames: ReplayFrame[] = [];

  constructor(
    runId: string,
    redactor: Redactor,
    now: () => string = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  ) {
    this.#runId = runId;
    this.#redactor = redactor;
    this.#now = now;
  }

  record(input: {
    readonly action: ReplayActionKind;
    readonly url: string;
    readonly target?: string | null;
    readonly detail?: string | null;
    readonly buildSha: string | null;
    readonly buildState: BuildState;
    readonly captureSha256?: string | null;
    readonly withheldReason?: string | null;
  }): ReplayFrame {
    const frame: ReplayFrame = {
      seq: this.#frames.length + 1,
      at: this.#now(),
      action: input.action,
      url: this.#redactor.redactUrl(input.url),
      target: input.target != null ? this.#redactor.redact(input.target) : null,
      detail: input.detail != null ? this.#redactor.redact(input.detail) : null,
      build_sha: input.buildSha,
      build_state: input.buildState,
      capture_sha256: input.captureSha256 ?? null,
      withheld_reason: input.withheldReason ?? null,
    };
    this.#frames.push(frame);
    return frame;
  }

  /** Re-redacts every frame with the latest redactor state before export (prevents pre-harvest secret races). */
  manifest(): ReplayManifest {
    return {
      schema: REPLAY_MANIFEST_SCHEMA,
      run_id: this.#runId,
      redaction_enforced: true,
      frames: this.#frames.map((f) => ({
        ...f,
        url: this.#redactor.redactUrl(f.url),
        target: f.target !== null ? this.#redactor.redact(f.target) : null,
        detail: f.detail !== null ? this.#redactor.redact(f.detail) : null,
      })),
    };
  }
}
