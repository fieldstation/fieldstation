// 0-token deterministic retest runner.
//
// Replays a prior verification run's `replay.json` actions through
// `CredentialBlindHarness` without invoking any LLM agent, checks the served
// build meta-tag against the new head SHA, evaluates deterministic assertions
// via pure `@fieldstationsh/core`, applies core retest demotion rules, and
// seals a follow-up `fieldstation-evidence/1` bundle linked via `run.follows`.

import { createHash } from "node:crypto";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  computeGuarantees,
  evaluateRetestAssertions,
  evaluateRetestOutcome,
  sealEvidenceBundle,
  type RetestAssertionResult,
  type RetestAssertionsSummary,
  type RetestDemotion,
  type RetestOutcome,
  type VerificationEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "@fieldstationsh/core";

import {
  FormLoginError,
  type FormLoginProfileConfig,
} from "./form-login.ts";
import {
  CredentialBlindHarness,
  DEFAULT_BUILD_META_TAG,
  REDACTED,
  REPLAY_MANIFEST_SCHEMA,
  detectSessionRejection,
  normalizeOrigin,
  type AccessSettings,
  type CdpTransport,
  type ReplayFrame,
  type ReplayManifest,
} from "./harness/index.ts";
import {
  buildRunNotes,
  resolveRunNotes,
  sanitizeNoteText,
  type RunNotesManifest,
} from "./run-notes.ts";

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

const EMPTY_ASSERTIONS: RetestAssertionsSummary = {
  total: 0,
  passed: 0,
  failed: 0,
  results: [],
};

export interface DeterministicRetestStepResult {
  readonly seq: number;
  readonly action: ReplayFrame["action"];
  readonly status: "passed" | "failed" | "blocked";
  readonly detail: string;
  readonly captureSha256: string | null;
  readonly withheldReason: string | null;
}

export interface DeterministicRetestOptions {
  readonly newRunId: string;
  readonly priorBundle: VerificationEvidenceBundle;
  readonly priorReplay: ReplayManifest;
  readonly priorNotes?: RunNotesManifest | null | undefined;
  readonly transport: CdpTransport;
  /** Optional target URL/origin override (preserves recorded paths on the new origin). */
  readonly targetUrlOverride?: string | undefined;
  readonly expectedHeadSha?: string | null | undefined;
  readonly buildMetaTag?: string | undefined;
  readonly access?: AccessSettings | undefined;
  readonly credentialSlot?: string | undefined;
  readonly formLogin?: FormLoginProfileConfig | undefined;
  readonly formLoginTimeoutMs?: number | undefined;
  readonly capturesDir?: string | undefined;
  readonly actorId: string;
  /** Optional deterministic visible-text assertions that must appear during replay to claim `fixed`. */
  readonly expectText?: readonly string[] | undefined;
  /** Optional deterministic visible-text assertions that must NOT appear during replay to claim `fixed`. */
  readonly forbidText?: readonly string[] | undefined;
  /** Optional CSS selectors (no `[...]` attribute selectors) that must match a visible element. */
  readonly expectSelector?: readonly string[] | undefined;
  /** Optional CSS selectors (no `[...]` attribute selectors) that must NOT match any visible element. */
  readonly forbidSelector?: readonly string[] | undefined;
  /** Optional segment-boundary URL or path-prefix assertions matched against the final post-replay URL. */
  readonly expectUrl?: readonly string[] | undefined;
  /** Optional expected HTTP status code(s) matched against primary document navigation status. */
  readonly expectStatus?: readonly number[] | undefined;
  readonly now?: (() => string) | undefined;
}

export interface DeterministicRetestResult {
  readonly bundle: VerificationEvidenceBundle;
  readonly replay: ReplayManifest;
  readonly notes: RunNotesManifest;
  readonly steps: readonly DeterministicRetestStepResult[];
  readonly assertions: RetestAssertionsSummary;
  readonly retestOutcome: RetestOutcome;
  readonly demotion: RetestDemotion | null;
  readonly captureCount: number;
  readonly withheldCaptureCount: number;
  readonly sessionRejected: boolean;
  /** True when rejection was an expired/rejected interactive session (eligible for `--refresh-on-expiry`), false for formLogin config errors. */
  readonly canRefreshSession: boolean;
  readonly sessionRejectionReason: string | null;
  readonly sessionHint: string | null;
}

/** Validates an untrusted `replay.json` manifest before executing replay or triage. */
export function validateReplayManifest(
  raw: unknown,
  options: { readonly allowEmptyFrames?: boolean } = {},
): ReplayManifest {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Replay manifest must be a JSON object");
  }
  const r = raw as Record<string, unknown>;
  if (r.schema !== REPLAY_MANIFEST_SCHEMA) {
    throw new Error(`Unsupported replay manifest schema: ${String(r.schema)}`);
  }
  if (typeof r.run_id !== "string" || r.run_id.trim() === "") {
    throw new Error("Replay manifest missing run_id");
  }
  if (!Array.isArray(r.frames) || (!options.allowEmptyFrames && r.frames.length === 0)) {
    throw new Error("Replay manifest contains no recorded frames to retest");
  }
  const validActions = new Set(["navigate", "click", "type", "press", "snapshot", "screenshot", "wait"]);
  const frames: ReplayFrame[] = [];
  for (const item of r.frames) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new Error("Replay manifest contains a malformed frame");
    }
    const f = item as Record<string, unknown>;
    if (typeof f.seq !== "number" || !Number.isInteger(f.seq) || f.seq < 1) {
      throw new Error("Replay frame has invalid seq");
    }
    if (typeof f.action !== "string" || !validActions.has(f.action)) {
      throw new Error(`Replay frame ${f.seq} has unsupported action ${String(f.action)}`);
    }
    if (typeof f.url !== "string") {
      throw new Error(`Replay frame ${f.seq} missing url`);
    }
    frames.push({
      seq: f.seq,
      at: typeof f.at === "string" ? f.at : "",
      action: f.action as ReplayFrame["action"],
      url: f.url,
      target: typeof f.target === "string" ? f.target : null,
      detail: typeof f.detail === "string" ? f.detail : null,
      build_sha: typeof f.build_sha === "string" ? f.build_sha : null,
      build_state:
        f.build_state === "known" || f.build_state === "changed" || f.build_state === "unverified"
          ? f.build_state
          : "unverified",
      capture_sha256: typeof f.capture_sha256 === "string" ? f.capture_sha256 : null,
      withheld_reason: typeof f.withheld_reason === "string" ? f.withheld_reason : null,
    });
  }
  return {
    schema: REPLAY_MANIFEST_SCHEMA,
    run_id: r.run_id,
    redaction_enforced: r.redaction_enforced === true,
    frames,
  };
}

function resolveReplayUrl(recordedUrl: string, overrideOrigin: string | null): string {
  const parsed = new URL(recordedUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Refusing replay navigation to disallowed protocol ${parsed.protocol}`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("Refusing replay navigation to URL containing embedded credentials");
  }
  if (overrideOrigin === null) return parsed.href;
  const target = new URL(overrideOrigin);
  return `${target.origin}${parsed.pathname}${parsed.search}${parsed.hash}`;
}

/** Extracts all unique http(s) origins referenced in a replay manifest. */
export function replayManifestOrigins(manifest: ReplayManifest): readonly string[] {
  const out: string[] = [];
  for (const f of manifest.frames) {
    const o = normalizeOrigin(f.url);
    if (o !== "null" && !out.includes(o)) out.push(o);
  }
  return out;
}

function hasRedactedPlaceholder(text: string | null): boolean {
  return text !== null && (text.includes(REDACTED) || text.includes(encodeURIComponent(REDACTED)));
}

/**
 * Replays `priorReplay` step-by-step at 0 LLM tokens and seals a follow-up
 * `fieldstation-evidence/1` retest bundle.
 */
export async function runDeterministicRetest(
  options: DeterministicRetestOptions,
): Promise<DeterministicRetestResult> {
  const now = options.now ?? (() => new Date().toISOString().replace(/\.\d{3}Z$/, "Z"));
  let harness: CredentialBlindHarness | null = null;

  try {
    const replayManifest = validateReplayManifest(options.priorReplay);
    if (replayManifest.run_id !== options.priorBundle.run.id) {
      throw new Error(
        `Replay manifest run_id (${replayManifest.run_id}) does not match prior bundle run.id (${options.priorBundle.run.id})`,
      );
    }

    const overrideOrigin =
      options.targetUrlOverride !== undefined ? normalizeOrigin(options.targetUrlOverride) : null;
    if (options.targetUrlOverride !== undefined && overrideOrigin === "null") {
      throw new Error(`Invalid retest target URL: ${options.targetUrlOverride}`);
    }

    const allowedOrigins = new Set<string>();
    if (overrideOrigin !== null) {
      allowedOrigins.add(overrideOrigin);
    } else {
      for (const o of replayManifestOrigins(replayManifest)) {
        allowedOrigins.add(o);
      }
    }
    if (allowedOrigins.size === 0) {
      throw new Error("Could not determine any valid http(s) origin from replay manifest");
    }

    const expectedHeadSha =
      options.expectedHeadSha !== undefined ? options.expectedHeadSha : options.priorBundle.change.head_sha;

    harness = new CredentialBlindHarness({
      runId: options.newRunId,
      transport: options.transport,
      allowedOrigins: [...allowedOrigins],
      ...(options.access !== undefined ? { access: options.access } : {}),
      expectedHeadSha,
      buildMetaTag: options.buildMetaTag ?? DEFAULT_BUILD_META_TAG,
      ...(options.capturesDir !== undefined ? { capturesDir: options.capturesDir } : {}),
      now,
    });

    const startedAt = now();
    const steps: DeterministicRetestStepResult[] = [];
    const limits: { id: string; summary_hash: string }[] = [];
    const limitNotes: { id: string; summary: string }[] = [];
    const pushLimit = (id: string, rawMsg: string) => {
      const clean = sanitizeNoteText(rawMsg, {
        redactText: harness ? (t) => harness!.redactText(t) : undefined,
      });
      limits.push({ id, summary_hash: sha256Hex(clean) });
      limitNotes.push({ id, summary: clean });
    };
    const seenCaptureHashes: string[] = [];
    const observedSnapshotTexts: string[] = [];
    const expectedStatusSet = new Set(options.expectStatus ?? []);
    let lastRecordedNavStatus: number | null = null;
    let statusFailureDuringNav = false;
    let hadFailure = false;
    let hadBlock = false;
    let hadWithheld = false;
    let screenshotAttempted = false;
    let sessionRejected = false;
    let canRefreshSession = false;
    let sessionRejectionReason: string | null = null;
    let sessionHint: string | null = null;

    await harness.start();

    // Execute declarative credential-blind HTML form sign-in BEFORE replaying any frames.
    if (options.formLogin !== undefined) {
      const hintOrigin = [...allowedOrigins][0] ?? "";
      const slotArg = options.credentialSlot ?? "<slot>";
      if (options.access?.formLogin === undefined) {
        hadBlock = true;
        sessionRejected = true;
        sessionHint = `Store formLogin credentials via \`fst creds set ${slotArg} --origin ${hintOrigin}\` and pass \`--credential-slot ${slotArg}\`.`;
        const msg = `Profile requires formLogin, but no formLogin credentials were provided in slot ${JSON.stringify(slotArg)}. ${sessionHint}`;
        pushLimit("lim-form-login-failed", msg);
        steps.push({
          seq: 1,
          action: "navigate",
          status: "blocked",
          detail: msg,
          captureSha256: null,
          withheldReason: null,
        });
      } else {
        try {
          await harness.performFormLogin(
            options.formLogin,
            options.access.formLogin,
            options.formLoginTimeoutMs !== undefined ? { timeoutMs: options.formLoginTimeoutMs } : {},
          );
        } catch (e) {
          hadBlock = true;
          sessionRejected = true;
          const reason =
            e instanceof FormLoginError
              ? e.message
              : harness.redactText(e instanceof Error ? e.message : String(e));
          sessionHint = `Verify formLogin selectors in .fieldstation.json and credentials in slot \`${slotArg}\` (\`fst creds set ${slotArg} --origin ${hintOrigin}\`).`;
          const msg = `Form sign-in failed: ${reason}. ${sessionHint}`;
          pushLimit("lim-form-login-failed", msg);
          steps.push({
            seq: 1,
            action: "navigate",
            status: "blocked",
            detail: msg,
            captureSha256: null,
            withheldReason: null,
          });
        }
      }
    }

    let navigatedOnce = false;
    for (const frame of hadBlock ? [] : replayManifest.frames) {
      if (frame.action === "wait") {
        steps.push({
          seq: frame.seq,
          action: "wait",
          status: "passed",
          detail: "skipped static wait",
          captureSha256: null,
          withheldReason: null,
        });
        continue;
      }

      if (frame.action === "navigate") {
        if (hasRedactedPlaceholder(frame.url)) {
          hadBlock = true;
          const msg = `Step ${frame.seq} navigate URL contains redacted secret parameter and cannot be replayed deterministically`;
          pushLimit(`lim-step-${frame.seq}`, msg);
          steps.push({ seq: frame.seq, action: "navigate", status: "blocked", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        try {
          const target = resolveReplayUrl(frame.url, overrideOrigin);
          const nav = await harness.navigate(target);
          navigatedOnce = true;
          if (nav.status !== null) lastRecordedNavStatus = nav.status;
          if (options.access !== undefined) {
            const explicitlyExpectingAuthStatus =
              (nav.status === 401 || nav.status === 403) &&
              expectedStatusSet.has(nav.status) &&
              nav.finalOriginAllowed !== false &&
              nav.redirectedToLoginWall !== true;
            const rejection = explicitlyExpectingAuthStatus
              ? { rejected: false, reason: null }
              : detectSessionRejection(nav);
            if (rejection.rejected) {
              hadBlock = true;
              sessionRejected = true;
              canRefreshSession = true;
              sessionRejectionReason = rejection.reason;
              const hintOrigin = [...allowedOrigins][0] ?? normalizeOrigin(target);
              const slotArg = options.credentialSlot ?? "<slot>";
              sessionHint = `Re-run \`fst creds login ${slotArg} --origin ${hintOrigin}\` to capture a fresh session.`;
              const msg = `${rejection.reason}. ${sessionHint}`;
              pushLimit("lim-session-rejected", msg);
              steps.push({
                seq: frame.seq,
                action: "navigate",
                status: "blocked",
                detail: msg,
                captureSha256: null,
                withheldReason: null,
              });
              break;
            }
          }
          const statusBad = nav.status !== null && nav.status >= 400 && !expectedStatusSet.has(nav.status);
          if (statusBad) {
            hadFailure = true;
            statusFailureDuringNav = true;
          }
          steps.push({
            seq: frame.seq,
            action: "navigate",
            status: statusBad ? "failed" : "passed",
            detail: `status=${String(nav.status ?? "unknown")}`,
            captureSha256: null,
            withheldReason: null,
          });
          if (statusBad) break;
        } catch (e) {
          hadBlock = true;
          const msg = harness.redactText(e instanceof Error ? e.message : String(e));
          pushLimit(`lim-step-${frame.seq}`, msg);
          steps.push({ seq: frame.seq, action: "navigate", status: "blocked", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        continue;
      }

      if (!navigatedOnce) {
        hadBlock = true;
        const msg = `Step ${frame.seq} (${frame.action}) occurred before any navigation frame`;
        pushLimit(`lim-step-${frame.seq}`, msg);
        steps.push({ seq: frame.seq, action: frame.action, status: "blocked", detail: msg, captureSha256: null, withheldReason: null });
        break;
      }

      if (frame.action === "type") {
        if (
          frame.target === null ||
          frame.detail === null ||
          hasRedactedPlaceholder(frame.target) ||
          hasRedactedPlaceholder(frame.detail)
        ) {
          hadBlock = true;
          const msg = `Step ${frame.seq} type input or selector was redacted or missing and cannot be replayed deterministically`;
          pushLimit(`lim-step-${frame.seq}`, msg);
          steps.push({ seq: frame.seq, action: "type", status: "blocked", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        try {
          await harness.type(frame.target, frame.detail);
          steps.push({ seq: frame.seq, action: "type", status: "passed", detail: frame.target, captureSha256: null, withheldReason: null });
        } catch (e) {
          hadFailure = true;
          const msg = harness.redactText(e instanceof Error ? e.message : String(e));
          steps.push({ seq: frame.seq, action: "type", status: "failed", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        continue;
      }

      if (frame.action === "click") {
        if (frame.target === null || hasRedactedPlaceholder(frame.target)) {
          hadBlock = true;
          const msg = `Step ${frame.seq} click selector was missing or redacted`;
          pushLimit(`lim-step-${frame.seq}`, msg);
          steps.push({ seq: frame.seq, action: "click", status: "blocked", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        try {
          await harness.click(frame.target);
          steps.push({ seq: frame.seq, action: "click", status: "passed", detail: frame.target, captureSha256: null, withheldReason: null });
        } catch (e) {
          hadFailure = true;
          const msg = harness.redactText(e instanceof Error ? e.message : String(e));
          steps.push({ seq: frame.seq, action: "click", status: "failed", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        continue;
      }

      if (frame.action === "press") {
        if (frame.target === null || hasRedactedPlaceholder(frame.target)) {
          hadBlock = true;
          const msg = `Step ${frame.seq} press key was missing or redacted`;
          pushLimit(`lim-step-${frame.seq}`, msg);
          steps.push({ seq: frame.seq, action: "press", status: "blocked", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        try {
          await harness.press(frame.target);
          steps.push({ seq: frame.seq, action: "press", status: "passed", detail: frame.target, captureSha256: null, withheldReason: null });
        } catch (e) {
          hadFailure = true;
          const msg = harness.redactText(e instanceof Error ? e.message : String(e));
          steps.push({ seq: frame.seq, action: "press", status: "failed", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        continue;
      }

      if (frame.action === "snapshot") {
        try {
          const snap = await harness.snapshot();
          observedSnapshotTexts.push(snap.text);
          steps.push({ seq: frame.seq, action: "snapshot", status: "passed", detail: "snapshot captured", captureSha256: null, withheldReason: null });
        } catch (e) {
          hadFailure = true;
          const msg = harness.redactText(e instanceof Error ? e.message : String(e));
          steps.push({ seq: frame.seq, action: "snapshot", status: "failed", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
        continue;
      }

      if (frame.action === "screenshot") {
        screenshotAttempted = true;
        try {
          const shot = await harness.screenshot(frame.detail ?? `retest-step-${frame.seq}`);
          if (shot.withheld) {
            hadWithheld = true;
          } else {
            seenCaptureHashes.push(shot.sha256);
          }
          steps.push({
            seq: frame.seq,
            action: "screenshot",
            status: "passed",
            detail: shot.withheld ? `withheld (${shot.withheldReason})` : "captured",
            captureSha256: shot.sha256,
            withheldReason: shot.withheldReason,
          });
        } catch (e) {
          hadFailure = true;
          const msg = harness.redactText(e instanceof Error ? e.message : String(e));
          steps.push({ seq: frame.seq, action: "screenshot", status: "failed", detail: msg, captureSha256: null, withheldReason: null });
          break;
        }
      }
    }

    // Re-check build after the final action in case an interaction triggered a navigation/deploy.
    if (navigatedOnce && !hadFailure && !hadBlock) {
      await harness.checkBuild().catch(() => {});
      // Fail closed if an interaction caused off-origin drift (prevents path-only --expect-url or --expect-status from passing on an unauthorized origin).
      if (!harness.isCurrentOriginAllowed()) {
        hadBlock = true;
        const offOrigin = harness.currentUrl();
        if (options.access !== undefined) {
          sessionRejected = true;
          canRefreshSession = true;
          sessionRejectionReason = `Session rejected: drifted off-origin to ${offOrigin} after replay interaction`;
          const hintOrigin = [...allowedOrigins][0] ?? "";
          const slotArg = options.credentialSlot ?? "<slot>";
          sessionHint = `Re-run \`fst creds login ${slotArg} --origin ${hintOrigin}\` to capture a fresh session.`;
          pushLimit("lim-session-rejected", `${sessionRejectionReason}. ${sessionHint}`);
        } else {
          pushLimit(
            "lim-retest-off-origin",
            `Replay drifted to ${offOrigin}, outside allowlisted origins (${[...allowedOrigins].join(", ")})`,
          );
        }
      }
    }

    // Evaluate all configured deterministic assertions purely via `@fieldstationsh/core`.
    const expectTexts = (options.expectText ?? []).filter((t) => t.length > 0);
    const forbidTexts = (options.forbidText ?? []).filter((t) => t.length > 0);
    const expectSelectors = (options.expectSelector ?? []).filter((s) => s.length > 0);
    const forbidSelectors = (options.forbidSelector ?? []).filter((s) => s.length > 0);
    const expectUrls = (options.expectUrl ?? []).filter((u) => u.length > 0);
    const expectStatuses = options.expectStatus ?? [];
    const hasConfiguredAssertions =
      expectTexts.length > 0 ||
      forbidTexts.length > 0 ||
      expectSelectors.length > 0 ||
      forbidSelectors.length > 0 ||
      expectUrls.length > 0 ||
      expectStatuses.length > 0;

    let assertions: RetestAssertionsSummary = EMPTY_ASSERTIONS;
    let assertionsExecuted = false;
    if (statusFailureDuringNav && !hadBlock && expectStatuses.length > 0) {
      // Surface the failed --expect-status diagnostic even when navigation aborted on 4xx/5xx.
      const rawStatusOnly = evaluateRetestAssertions({
        expectStatus: expectStatuses,
        observedTexts: [],
        selectorVisibility: {},
        finalUrl: null,
        primaryStatus: lastRecordedNavStatus,
      });
      const redactForAssertion = (s: string) =>
        sanitizeNoteText(s, { redactText: (t) => harness!.redactText(t), maxChars: 300 });
      assertions = {
        total: rawStatusOnly.total,
        passed: rawStatusOnly.passed,
        failed: rawStatusOnly.failed,
        results: rawStatusOnly.results.map((r) => ({
          kind: r.kind,
          target: redactForAssertion(r.target),
          passed: r.passed,
          reason: redactForAssertion(r.reason),
        })),
      };
      assertionsExecuted = assertions.total > 0;
    } else if (hasConfiguredAssertions && navigatedOnce && !hadFailure && !hadBlock) {
      try {
        if ((expectTexts.length > 0 || forbidTexts.length > 0) && observedSnapshotTexts.length === 0) {
          const finalSnap = await harness.snapshot();
          observedSnapshotTexts.push(finalSnap.text);
        }
        const selectorVisibility: Record<string, boolean> = {};
        const uniqueSelectors = [...new Set([...expectSelectors, ...forbidSelectors])];
        for (const sel of uniqueSelectors) {
          selectorVisibility[sel] = await harness.hasVisibleSelector(sel);
        }
        const finalUrl = harness.currentUrl();
        const primaryStatus = harness.lastNavigationStatus() ?? lastRecordedNavStatus;

        const rawAssertions = evaluateRetestAssertions({
          expectText: expectTexts,
          forbidText: forbidTexts,
          expectSelector: expectSelectors,
          forbidSelector: forbidSelectors,
          expectUrl: expectUrls,
          expectStatus: expectStatuses,
          observedTexts: observedSnapshotTexts,
          selectorVisibility,
          finalUrl: finalUrl !== "" && finalUrl !== "about:blank" ? finalUrl : null,
          primaryStatus,
        });
        const redactForAssertion = (s: string) =>
          sanitizeNoteText(s, { redactText: (t) => harness!.redactText(t), maxChars: 300 });
        const sanitizedResults: RetestAssertionResult[] = rawAssertions.results.map((r) => ({
          kind: r.kind,
          target: redactForAssertion(r.target),
          passed: r.passed,
          reason: redactForAssertion(r.reason),
        }));
        assertions = {
          total: rawAssertions.total,
          passed: rawAssertions.passed,
          failed: rawAssertions.failed,
          results: sanitizedResults,
        };
        assertionsExecuted = assertions.total > 0;

        if (assertions.failed > 0) {
          hadFailure = true;
          const failureSummary = assertions.results
            .filter((r) => !r.passed)
            .map((r) => `${r.kind}: ${r.reason}`)
            .join("; ");
          steps.push({
            seq: steps.length + 1,
            action: "snapshot",
            status: "failed",
            detail: `Assertions failed (${assertions.passed}/${assertions.total} passed): ${failureSummary}`,
            captureSha256: null,
            withheldReason: null,
          });
        } else if (assertions.total > 0) {
          steps.push({
            seq: steps.length + 1,
            action: "snapshot",
            status: "passed",
            detail: `assertions passed (${assertions.passed}/${assertions.total})`,
            captureSha256: null,
            withheldReason: null,
          });
        }
      } catch (e) {
        hadBlock = true;
        const msg = harness.redactText(e instanceof Error ? e.message : String(e));
        pushLimit("lim-retest-assertions", msg);
      }
    }

    // Only capture a fallback final screenshot if the replay had NO screenshot steps at all.
    if (!hadFailure && !hadBlock && !screenshotAttempted && navigatedOnce) {
      try {
        const finalShot = await harness.screenshot("retest-final");
        if (finalShot.withheld) {
          hadWithheld = true;
        } else {
          seenCaptureHashes.push(finalShot.sha256);
        }
      } catch (e) {
        hadBlock = true;
        const msg = harness.redactText(e instanceof Error ? e.message : String(e));
        pushLimit("lim-retest-final-screenshot", msg);
      }
    }

    const buildSummary = harness.buildSummary();
    const endedAt = now();
    const runEnd = hadBlock ? "blocked" : "completed";
    const reportedOutcome: RetestOutcome = hadFailure
      ? "still-reproduces"
      : hadBlock
        ? "inconclusive"
        : "fixed";

    const hasOpenPriorFindings = options.priorBundle.findings.some((f) => !f.withdrawn_by_agent);
    const evaluation = evaluateRetestOutcome({
      reported: reportedOutcome,
      runEnd,
      buildState: buildSummary.build_state,
      checkedSha: buildSummary.checked_sha,
      priorBuildSha: options.priorBundle.change.checked_sha,
      prHeadServed: buildSummary.pr_head_served,
      hasEvidence: seenCaptureHashes.length > 0,
      hasAssertions: !hasOpenPriorFindings || assertionsExecuted,
      assertions,
    });

    if (evaluation.demotion !== null) {
      pushLimit(
        `lim-retest-${evaluation.demotion}`,
        evaluation.demotion === "no-evidence" && hadWithheld
          ? "All retest screenshots were withheld due to secret display"
          : evaluation.demotion === "no-assertions"
            ? "Deterministic replay captured fresh evidence on the new build, but has no automated assertions to confirm prior findings are fixed — inspect captures in `fst triage` or pass `--expect-text`, `--forbid-text`, `--expect-selector`, `--forbid-selector`, `--expect-url`, or `--expect-status`"
            : `Retest demoted from fixed to inconclusive (${evaluation.demotion})`,
      );
    }

    const replayCheckOutcome =
      evaluation.counted === "fixed" && seenCaptureHashes.length > 0 && limits.length === 0
        ? ("passed" as const)
        : evaluation.counted === "still-reproduces" || evaluation.counted === "partly-fixed"
          ? ("failed" as const)
          : ("blocked" as const);

    const canClaimVerified =
      runEnd === "completed" &&
      evaluation.counted === "fixed" &&
      limits.length === 0 &&
      seenCaptureHashes.length > 0 &&
      buildSummary.build_state === "known" &&
      buildSummary.pr_head_served === true;

    const allCaptures = harness.captures();
    const nonWithheldCaptures = allCaptures.filter((c) => c.withheldReason === null);
    const guarantees = computeGuarantees({
      confinement: "none",
      ownAgent: false,
      harnessCaptures: nonWithheldCaptures.length,
      hiddenCredentialCount: harness.hiddenCredentialCount,
    });

    const carriedFindings = options.priorBundle.findings.map((f) => ({
      ...f,
      evidence_hashes: [...seenCaptureHashes],
      human_decision: null,
      retests: [
        ...f.retests,
        {
          run_id: options.newRunId,
          kind: "verify" as const,
          outcome: evaluation.counted,
          checked_sha: buildSummary.checked_sha,
        },
      ],
    }));

    const replayCheckText = sanitizeNoteText(
      `Deterministic 0-token replay of ${options.priorBundle.run.id}`,
      { redactText: (t) => harness!.redactText(t), maxChars: 300 },
    );
    const assertionChecks = assertions.results.map((r, idx) => {
      const id = `chk-assert-${idx + 1}`;
      const text = sanitizeNoteText(`Assertion ${r.kind}: ${r.target}`, {
        redactText: (t) => harness!.redactText(t),
        maxChars: 300,
      });
      return {
        bundleCheck: {
          id,
          text_hash: sha256Hex(text),
          source: "ticket" as const,
          outcome: r.passed ? ("passed" as const) : ("failed" as const),
          basis: "seen" as const,
          evidence_hashes: seenCaptureHashes,
        },
        noteCheck: {
          id,
          text,
          reason: r.reason,
        },
      };
    });

    const body: VerificationEvidenceBundleBody = {
      schema: EVIDENCE_BUNDLE_SCHEMA,
      exported_at: endedAt,
      change: {
        host: options.priorBundle.change.host,
        repo: options.priorBundle.change.repo,
        pr: options.priorBundle.change.pr,
        head_sha: expectedHeadSha,
        checked_sha: buildSummary.checked_sha,
        build_state: buildSummary.build_state,
        pr_head_served: buildSummary.pr_head_served,
      },
      run: {
        id: options.newRunId,
        kind: "retest",
        follows: options.priorBundle.run.id,
        started_at: startedAt,
        ended_at: endedAt,
        end: runEnd,
        change_verified: canClaimVerified ? true : evaluation.counted === "still-reproduces" ? false : null,
      },
      execution: {
        executor_kind: "deterministic-retest",
        model: null,
        confinement: "none",
        guarantees,
        initiated_by: {
          actor_id: options.actorId,
          github_login_hash: null,
          is_pr_author: null,
        },
      },
      risk_and_scope: options.priorBundle.risk_and_scope,
      checks: [
        {
          id: "chk-retest-replay",
          text_hash: sha256Hex(replayCheckText),
          source: "ticket",
          outcome: replayCheckOutcome,
          basis: "seen",
          evidence_hashes: seenCaptureHashes,
        },
        ...assertionChecks.map((a) => a.bundleCheck),
      ],
      limits,
      findings: carriedFindings,
      human_post: null,
    };

    const bundle = sealEvidenceBundle(body, sha256Hex, true);
    const replay = harness.replayManifest();

    const resolvedPriorNotes = resolveRunNotes(options.priorBundle, options.priorNotes);
    const carriedFindingNotes: {
      id: string;
      title: string;
      summary: string;
      check_id: string | null;
      evidence_hashes: readonly string[];
    }[] = [];
    for (const f of carriedFindings) {
      const priorResolved = resolvedPriorNotes.findings.get(f.id);
      if (priorResolved?.status === "verified") {
        carriedFindingNotes.push({
          id: f.id,
          title: priorResolved.note.title,
          summary: priorResolved.note.summary,
          check_id: f.check_id,
          evidence_hashes: f.evidence_hashes,
        });
      }
    }
    const assertionReasonPart =
      assertions.total > 0 ? `; assertions: ${assertions.passed}/${assertions.total} passed` : "";
    const notes = buildRunNotes({
      runId: options.newRunId,
      checks: [
        {
          id: "chk-retest-replay",
          text: replayCheckText,
          reason: `Replayed ${steps.length} step(s)${assertionReasonPart}; outcome: ${evaluation.counted}`,
        },
        ...assertionChecks.map((a) => a.noteCheck),
      ],
      limits: limitNotes,
      findings: carriedFindingNotes,
      redactText: (t) => harness!.redactText(t),
    });

    return {
      bundle,
      replay,
      notes,
      steps,
      assertions,
      retestOutcome: evaluation.counted,
      demotion: evaluation.demotion,
      captureCount: allCaptures.length,
      withheldCaptureCount: allCaptures.length - nonWithheldCaptures.length,
      sessionRejected,
      canRefreshSession,
      sessionRejectionReason,
      sessionHint,
    };
  } finally {
    if (harness !== null) {
      await harness.close().catch(() => {});
    } else {
      await options.transport.close().catch(() => {});
    }
  }
}
