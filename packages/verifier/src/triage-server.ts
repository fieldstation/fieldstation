// Ephemeral `localhost` human triage server (`fst triage <run-id>`).
//
// Zero Electron, zero external runtime deps — plain `node:http` bound strictly
// to `127.0.0.1:0` with per-session random auth/CSRF token, strict CSP, and
// automatic shutdown when the human finishes.
//
// Hard invariants enforced here:
// - Never serves withheld screenshot bytes (even by direct hash request).
// - Never auto-emits `sufficiency: "human-confirmed-in-scope"`.
// - Never publishes to GitHub autonomously (displays human-gated `fst publish` command).
// - Rejects secrets, emails, and `@`-mentions in any human triage note before re-sealing.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, isAbsolute, join, relative } from "node:path";

import {
  gradeEvidenceBundle,
  guaranteesLine,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "@fieldstation/core";

import type { ReplayFrame, ReplayManifest } from "./harness/replay.ts";
import { Redactor } from "./harness/secrets.ts";

const MAX_BODY_BYTES = 128 * 1024;
const SHA256_RE = /^[0-9a-f]{64}$/;
// Strict parity with `@fieldstation/github` `personalDataPattern` + `containsSecret`
const PERSONAL_DATA_RE = /@[A-Za-z0-9]/;
const EXTRA_SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /[?&#](?:token|access_token|api_key|apikey|secret|password|passwd|session|session_id|jwt|auth)=[^&#\s]+/i,
  /\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|session[_-]?token)\s*[:=]\s*["']?[^\s"']{6,}/i,
];
const ALLOWED_IMAGE_MIME = new Set(["image/png", "image/jpeg", "image/webp"]);

const VALID_VALIDITY = new Set(["confirmed", "disputed", "dismissed"]);
const VALID_PLAN = new Set(["fix", "later", "accept-risk", "wont-fix"]);
const VALID_SEVERITY = new Set(["critical", "high", "medium", "low"]);

export interface TriageCaptureItem {
  readonly sha256: string;
  readonly filePath: string;
  readonly mediaType: string;
}

export interface TriageDecisionInput {
  readonly findingId: string;
  readonly validity: "confirmed" | "disputed" | "dismissed" | null;
  readonly severity: "critical" | "high" | "medium" | "low" | null;
  readonly plan: "fix" | "later" | "accept-risk" | "wont-fix" | null;
  readonly dismissalReason: string | null;
}

export interface TriageServerOptions {
  readonly runDir: string;
  readonly bundlePath: string;
  readonly bundle: VerificationEvidenceBundle;
  readonly replay: ReplayManifest | null;
  readonly captures: readonly TriageCaptureItem[];
  readonly actorId: string;
  readonly now?: () => string;
}

export interface TriageResult {
  readonly bundle: VerificationEvidenceBundle;
  readonly decisionsUpdated: number;
  readonly finishedBy: "user" | "closed";
}

export interface TriageServerHandle {
  readonly url: string;
  readonly origin: string;
  readonly token: string;
  readonly done: Promise<TriageResult>;
  close(): Promise<TriageResult>;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function sha256Bytes(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function constantTimeEquals(a: string | undefined, b: string): boolean {
  if (a === undefined) return false;
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function mediaTypeFor(path: string): string {
  const ext = extname(path).toLowerCase();
  if (ext === ".jpg" || ext === ".jpeg") return "image/jpeg";
  if (ext === ".webp") return "image/webp";
  return "image/png";
}

function applySecurityHeaders(res: ServerResponse, nonce: string): void {
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'none'; img-src 'self'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown);
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function frameCaption(frame: ReplayFrame, prevFrame: ReplayFrame | undefined): string {
  const parts: string[] = [`#${frame.seq}`];
  if (frame.at !== "") parts.push(frame.at.slice(11, 19) + " UTC");
  if (prevFrame !== undefined && prevFrame.action !== "screenshot") {
    const targetSuffix = prevFrame.target ? ` ${prevFrame.target}` : "";
    parts.push(`after ${prevFrame.action}${targetSuffix}`);
  }
  if (frame.detail !== null && frame.detail.trim() !== "") {
    parts.push(frame.detail);
  }
  return parts.join(" · ");
}

/**
 * Applies validated human triage decisions to `bundle`, re-seals canonical SHA-256,
 * and ensures zero secrets/PII and full `fieldstation-evidence/1` validity.
 */
export function applyTriageDecisions(
  bundle: VerificationEvidenceBundle,
  decisions: readonly TriageDecisionInput[],
  actorId: string,
  decidedAt: string,
): { readonly bundle: VerificationEvidenceBundle; readonly updatedCount: number } {
  const redactor = new Redactor();
  const byId = new Map<string, TriageDecisionInput>();
  for (const d of decisions) {
    if (d.validity !== null && !VALID_VALIDITY.has(d.validity)) {
      throw new Error(`Invalid validity ${String(d.validity)} for finding ${d.findingId}`);
    }
    if (d.plan !== null && !VALID_PLAN.has(d.plan)) {
      throw new Error(`Invalid plan ${String(d.plan)} for finding ${d.findingId}`);
    }
    if (d.severity !== null && !VALID_SEVERITY.has(d.severity)) {
      throw new Error(`Invalid severity ${String(d.severity)} for finding ${d.findingId}`);
    }
    if (d.validity === null && (d.plan !== null || d.severity !== null)) {
      throw new Error(`Finding ${d.findingId}: choose validity before setting severity or plan`);
    }
    if (d.validity === "dismissed" && d.plan === "fix") {
      throw new Error(`Finding ${d.findingId}: a dismissed finding cannot have plan "fix"`);
    }
    if (d.dismissalReason !== null && d.dismissalReason.trim() !== "") {
      if (d.validity !== "dismissed") {
        throw new Error(`Finding ${d.findingId}: dismissalReason is only valid when validity is "dismissed"`);
      }
      const reason = d.dismissalReason.trim();
      if (reason.length > 240) {
        throw new Error("Dismissal reason must be <= 240 characters");
      }
      if (
        PERSONAL_DATA_RE.test(reason) ||
        redactor.holds(reason) ||
        EXTRA_SECRET_PATTERNS.some((p) => p.test(reason))
      ) {
        throw new Error("Dismissal reason must not contain @-mentions, emails, or secrets");
      }
    }
    byId.set(d.findingId, d);
  }

  let updatedCount = 0;
  const nextFindings = bundle.findings.map((f) => {
    const d = byId.get(f.id);
    if (d === undefined) return f;
    const cleanReason =
      d.validity === "dismissed" && d.dismissalReason !== null && d.dismissalReason.trim() !== ""
        ? d.dismissalReason.trim()
        : null;
    const clearing = d.validity === null && d.plan === null && d.severity === null;
    const prev = f.human_decision;
    const unchanged = clearing
      ? prev === null
      : prev !== null &&
        prev.validity === d.validity &&
        prev.severity === d.severity &&
        prev.plan === d.plan &&
        prev.dismissal_reason === cleanReason;
    if (unchanged) return f;
    updatedCount++;
    return {
      ...f,
      human_decision: clearing
        ? null
        : {
            validity: d.validity,
            dismissal_reason: cleanReason,
            severity: d.severity,
            plan: d.plan,
            decided_by_actor: actorId,
            decided_at: decidedAt,
          },
    };
  });

  if (updatedCount === 0) {
    return { bundle, updatedCount: 0 };
  }

  const { integrity: _oldIntegrity, ...restBody } = bundle;
  const body: VerificationEvidenceBundleBody = {
    ...restBody,
    findings: nextFindings,
  };
  const resealed = sealEvidenceBundle(body, sha256Hex, bundle.integrity.redaction_enforced);
  const errors = validateEvidenceBundle(resealed, sha256Hex);
  if (errors.length > 0) {
    throw new Error(`Re-sealed bundle failed validation: ${errors.join("; ")}`);
  }
  return { bundle: resealed, updatedCount };
}

function renderTriageHtml(
  bundle: VerificationEvidenceBundle,
  replay: ReplayManifest | null,
  allowedCaptureHashes: ReadonlySet<string>,
  token: string,
  nonce: string,
): string {
  const grade = gradeEvidenceBundle(bundle, bundle.change.head_sha);
  const prLabel =
    bundle.change.host === "local"
      ? "Local URL run"
      : `${bundle.change.repo}#${bundle.change.pr}`;
  const publishCmd =
    bundle.change.host === "local"
      ? null
      : `fst publish ${bundle.change.repo}#${bundle.change.pr} --run-by person --confirm --run ${bundle.run.id}`;

  const frames = replay?.frames ?? [];
  const screenshotFrames = frames
    .map((frame, idx) => ({ frame, prev: idx > 0 ? frames[idx - 1] : undefined }))
    .filter(({ frame }) => frame.action === "screenshot" || frame.capture_sha256 !== null);

  const captureCardsHtml =
    screenshotFrames.length > 0
      ? screenshotFrames
          .map(({ frame, prev }) => {
            const cap = escapeHtml(frameCaption(frame, prev));
            const hash = frame.capture_sha256;
            if (frame.withheld_reason !== null || hash === null || !allowedCaptureHashes.has(hash)) {
              const why = escapeHtml(frame.withheld_reason ?? "capture unavailable");
              return `<figure class="card withheld">
                <div class="withheld-box">Screenshot withheld<br><span>${why}</span></div>
                <figcaption>${cap}</figcaption>
              </figure>`;
            }
            const imgUrl = `/captures/${encodeURIComponent(hash)}?token=${encodeURIComponent(token)}`;
            return `<figure class="card">
              <img src="${imgUrl}" alt="Capture ${escapeHtml(hash.slice(0, 8))}" loading="lazy">
              <figcaption>${cap} · <code>${escapeHtml(hash.slice(0, 12))}</code></figcaption>
            </figure>`;
          })
          .join("\n")
      : allowedCaptureHashes.size > 0
        ? [...allowedCaptureHashes]
            .map((hash, idx) => {
              const imgUrl = `/captures/${encodeURIComponent(hash)}?token=${encodeURIComponent(token)}`;
              return `<figure class="card">
                <img src="${imgUrl}" alt="Capture ${escapeHtml(hash.slice(0, 8))}" loading="lazy">
                <figcaption>Capture #${idx + 1} · <code>${escapeHtml(hash.slice(0, 12))}</code></figcaption>
              </figure>`;
            })
            .join("\n")
        : `<p class="muted">No screenshots recorded in this run.</p>`;

  const findingsHtml =
    bundle.findings.length === 0
      ? `<p class="muted">No agent-reported findings in this run. Verify captures above, then use the human-gated publish command below.</p>`
      : bundle.findings
          .map((f) => {
            const hd = f.human_decision;
            const selOpt = (val: string, current: string | null, label: string) =>
              `<option value="${escapeHtml(val)}"${current === val ? " selected" : ""}>${escapeHtml(label)}</option>`;
            const retestsHtml =
              f.retests.length === 0
                ? ""
                : `<div class="muted">Retests: ${f.retests.map((r) => `<code>${escapeHtml(r.run_id)}</code>: ${escapeHtml(r.outcome)}`).join(", ")}</div>`;
            return `<div class="finding" data-finding-id="${escapeHtml(f.id)}">
              <div class="finding-head">
                <strong><code>${escapeHtml(f.id)}</code></strong>
                <span class="pill">${escapeHtml(f.basis)}</span>
                ${f.withdrawn_by_agent ? '<span class="pill warn">withdrawn by agent</span>' : ""}
                <span class="muted">title hash: <code>${escapeHtml(f.title_hash.slice(0, 12))}</code></span>
              </div>
              ${retestsHtml}
              <div class="controls">
                <label>Validity
                  <select name="validity">
                    ${selOpt("", hd?.validity ?? null, "— undecided —")}
                    ${selOpt("confirmed", hd?.validity ?? null, "Confirmed")}
                    ${selOpt("disputed", hd?.validity ?? null, "Disputed")}
                    ${selOpt("dismissed", hd?.validity ?? null, "Dismissed")}
                  </select>
                </label>
                <label>Severity
                  <select name="severity">
                    ${selOpt("", hd?.severity ?? null, "— none —")}
                    ${selOpt("critical", hd?.severity ?? null, "Critical")}
                    ${selOpt("high", hd?.severity ?? null, "High")}
                    ${selOpt("medium", hd?.severity ?? null, "Medium")}
                    ${selOpt("low", hd?.severity ?? null, "Low")}
                  </select>
                </label>
                <label>Plan
                  <select name="plan">
                    ${selOpt("", hd?.plan ?? null, "— none —")}
                    ${selOpt("fix", hd?.plan ?? null, "Fix before merge")}
                    ${selOpt("later", hd?.plan ?? null, "Follow-up later")}
                    ${selOpt("accept-risk", hd?.plan ?? null, "Accept risk")}
                    ${selOpt("wont-fix", hd?.plan ?? null, "Won't fix")}
                  </select>
                </label>
                <label>Dismissal note (no @mentions/emails/secrets)
                  <input type="text" name="dismissalReason" maxlength="240" value="${escapeHtml(hd?.dismissal_reason ?? "")}" placeholder="Optional when dismissed">
                </label>
              </div>
            </div>`;
          })
          .join("\n");

  const checkedShort = bundle.change.checked_sha ? bundle.change.checked_sha.slice(0, 7) : "unknown";
  const headShort = bundle.change.head_sha ? bundle.change.head_sha.slice(0, 7) : "unknown";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Fieldstation Triage — ${escapeHtml(bundle.run.id)}</title>
  <style nonce="${nonce}">
    :root { color-scheme: light dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { max-width: 1040px; margin: 0 auto; padding: 24px 20px 64px; line-height: 1.5; }
    header { border-bottom: 1px solid color-mix(in srgb, currentColor 18%, transparent); padding-bottom: 16px; margin-bottom: 20px; }
    h1 { margin: 0 0 8px; font-size: 1.4rem; }
    h2 { margin: 28px 0 12px; font-size: 1.1rem; }
    .meta { display: flex; flex-wrap: wrap; gap: 10px 18px; font-size: 0.92rem; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.8rem; border: 1px solid color-mix(in srgb, currentColor 25%, transparent); }
    .pill.warn { border-color: #d97706; color: #d97706; }
    .muted { opacity: 0.75; font-size: 0.9rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 16px; }
    .card { margin: 0; border: 1px solid color-mix(in srgb, currentColor 18%, transparent); border-radius: 8px; overflow: hidden; }
    .card img { width: 100%; display: block; background: #111; }
    .card figcaption { padding: 10px 12px; font-size: 0.85rem; }
    .withheld-box { padding: 36px 16px; text-align: center; font-weight: 600; background: color-mix(in srgb, #d97706 12%, transparent); }
    .withheld-box span { font-weight: 400; font-size: 0.85rem; }
    .finding { border: 1px solid color-mix(in srgb, currentColor 18%, transparent); border-radius: 8px; padding: 14px; margin-bottom: 12px; }
    .finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }
    .controls { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
    .controls label { display: flex; flex-direction: column; gap: 4px; font-size: 0.84rem; }
    select, input[type=text] { padding: 6px 8px; border-radius: 6px; border: 1px solid color-mix(in srgb, currentColor 28%, transparent); background: transparent; color: inherit; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 20px; align-items: center; }
    button { padding: 8px 16px; border-radius: 6px; border: 1px solid color-mix(in srgb, currentColor 30%, transparent); cursor: pointer; font-weight: 600; background: transparent; color: inherit; }
    button.primary { background: #2563eb; color: #fff; border-color: #2563eb; }
    pre.cmd { padding: 12px 14px; border-radius: 8px; background: color-mix(in srgb, currentColor 8%, transparent); overflow-x: auto; font-size: 0.88rem; }
    #status { font-size: 0.9rem; font-weight: 500; }
  </style>
</head>
<body>
  <header>
    <h1>Fieldstation Local Triage · ${escapeHtml(prLabel)}</h1>
    <div class="meta">
      <span><strong>Run:</strong> <code>${escapeHtml(bundle.run.id)}</code> (${escapeHtml(bundle.run.kind)})</span>
      <span><strong>Build:</strong> <code>${escapeHtml(checkedShort)}</code> / head <code>${escapeHtml(headShort)}</code> (<code>${escapeHtml(bundle.change.build_state)}</code>)</span>
      <span><strong>Claim:</strong> <code>${escapeHtml(grade.claim)}</code></span>
      <span><strong>Provenance:</strong> <code>${escapeHtml(grade.provenance)}</code></span>
      <span><strong>Sufficiency:</strong> <code>${escapeHtml(grade.sufficiency)}</code></span>
    </div>
    <p class="muted"><strong>Guarantees:</strong> ${escapeHtml(guaranteesLine(bundle.execution.guarantees))}</p>
  </header>

  <section>
    <h2>Captures (run order)</h2>
    <div class="grid">${captureCardsHtml}</div>
  </section>

  <section>
    <h2>Findings (human decision required; models propose, humans decide)</h2>
    ${findingsHtml}
    <div class="actions">
      ${bundle.findings.length > 0 ? '<button id="save-btn" class="primary" type="button">Save Decisions & Re-Seal Bundle</button>' : ""}
      <button id="finish-btn" type="button">Finish & Close Triage Server</button>
      <span id="status" role="status"></span>
    </div>
  </section>

  ${
    publishCmd !== null
      ? `<section>
          <h2>Human-Gated Publish Handoff</h2>
          <p class="muted">Fieldstation never publishes autonomously. When satisfied, run:</p>
          <pre class="cmd">${escapeHtml(publishCmd)}</pre>
        </section>`
      : ""
  }

  <script nonce="${nonce}">
    const TOKEN = ${JSON.stringify(token)};
    const statusEl = document.getElementById("status");
    const saveBtn = document.getElementById("save-btn");
    const finishBtn = document.getElementById("finish-btn");

    if (saveBtn) {
      saveBtn.addEventListener("click", async () => {
        statusEl.textContent = "Saving...";
        const cards = Array.from(document.querySelectorAll(".finding"));
        const decisions = cards.map((card) => {
          const val = (name) => {
            const el = card.querySelector('[name="' + name + '"]');
            const v = el ? el.value.trim() : "";
            return v === "" ? null : v;
          };
          return {
            findingId: card.getAttribute("data-finding-id"),
            validity: val("validity"),
            severity: val("severity"),
            plan: val("plan"),
            dismissalReason: val("dismissalReason"),
          };
        });
        try {
          const res = await fetch("/api/decision", {
            method: "POST",
            headers: { "content-type": "application/json", "x-fieldstation-token": TOKEN },
            body: JSON.stringify({ decisions }),
          });
          const data = await res.json();
          if (!res.ok) {
            statusEl.textContent = "Error: " + (data.error || res.statusText);
            return;
          }
          statusEl.textContent = "Saved (" + data.updatedCount + " finding(s) re-sealed; sha " + data.bundleSha256.slice(0, 12) + ").";
        } catch (err) {
          statusEl.textContent = "Request failed: " + String(err);
        }
      });
    }

    if (finishBtn) {
      finishBtn.addEventListener("click", async () => {
        statusEl.textContent = "Closing triage server...";
        try {
          await fetch("/api/finish", {
            method: "POST",
            headers: { "content-type": "application/json", "x-fieldstation-token": TOKEN },
            body: "{}",
          });
          statusEl.textContent = "Done. You may close this tab.";
        } catch {
          statusEl.textContent = "Closed.";
        }
      });
    }
  </script>
</body>
</html>`;
}

/**
 * Starts the ephemeral localhost triage HTTP server for a single local run.
 * Resolves `done` automatically when the human clicks Finish or `close()` is called.
 */
export async function startTriageServer(options: TriageServerOptions): Promise<TriageServerHandle> {
  const token = randomBytes(32).toString("hex");
  const now = options.now ?? (() => new Date().toISOString().replace(/\.\d{3}Z$/, "Z"));
  const runDirReal = realpathSync(options.runDir);
  if (!existsSync(options.bundlePath)) {
    throw new Error(`Bundle path does not exist: ${options.bundlePath}`);
  }
  const bundlePathReal = realpathSync(options.bundlePath);
  const relBundle = relative(runDirReal, bundlePathReal);
  if (relBundle === "" || relBundle.startsWith("..") || isAbsolute(relBundle)) {
    throw new Error(`Bundle path ${options.bundlePath} escapes run directory ${runDirReal}`);
  }

  // Build strict allowlist of non-withheld captures inside `captures/` only.
  const withheldHashes = new Set<string>();
  for (const f of options.replay?.frames ?? []) {
    if (f.capture_sha256 !== null && f.withheld_reason !== null) {
      withheldHashes.add(f.capture_sha256);
    }
  }
  const capturesRoot = join(runDirReal, "captures");
  const capturesRootReal = existsSync(capturesRoot) ? realpathSync(capturesRoot) : null;
  const captureMap = new Map<string, TriageCaptureItem>();
  if (capturesRootReal !== null) {
    const relCapturesRoot = relative(runDirReal, capturesRootReal);
    if (relCapturesRoot !== "" && !relCapturesRoot.startsWith("..") && !isAbsolute(relCapturesRoot)) {
      for (const cap of options.captures) {
        if (!SHA256_RE.test(cap.sha256) || withheldHashes.has(cap.sha256)) continue;
        if (!existsSync(cap.filePath)) continue;
        const real = realpathSync(cap.filePath);
        const rel = relative(capturesRootReal, real);
        if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) continue;
        const candidateMime = cap.mediaType !== "" && ALLOWED_IMAGE_MIME.has(cap.mediaType)
          ? cap.mediaType
          : mediaTypeFor(real);
        if (!ALLOWED_IMAGE_MIME.has(candidateMime)) continue;
        captureMap.set(cap.sha256, {
          sha256: cap.sha256,
          filePath: real,
          mediaType: candidateMime,
        });
      }
    }
  }

  let currentBundle = options.bundle;
  let decisionsUpdated = 0;
  let mutationChain: Promise<void> = Promise.resolve();
  let expectedHost = "";
  let origin = "";
  let settled = false;
  let resolveDone!: (result: TriageResult) => void;
  const done = new Promise<TriageResult>((resolve) => {
    resolveDone = resolve;
  });

  const server: Server = createServer((req, res) => {
    const nonce = randomBytes(16).toString("hex");
    applySecurityHeaders(res, nonce);

    // Prevent DNS rebinding: require exact loopback Host header matching bound port.
    if (expectedHost !== "" && req.headers.host !== expectedHost) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8" }).end("Forbidden Host");
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? "/", origin || "http://127.0.0.1");
    } catch {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8" }).end("Malformed URL");
      return;
    }
    const pathname = parsedUrl.pathname;

    if (req.method === "GET") {
      const qToken = parsedUrl.searchParams.get("token") ?? undefined;
      if (!constantTimeEquals(qToken, token)) {
        res.writeHead(401, { "content-type": "text/plain; charset=utf-8" }).end("Unauthorized");
        return;
      }

      if (pathname === "/") {
        const html = renderTriageHtml(
          currentBundle,
          options.replay,
          new Set(captureMap.keys()),
          token,
          nonce,
        );
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html);
        return;
      }

      if (pathname.startsWith("/captures/")) {
        const hash = pathname.slice("/captures/".length);
        const cap = SHA256_RE.test(hash) ? captureMap.get(hash) : undefined;
        if (cap === undefined) {
          res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
          return;
        }
        try {
          const bytes = readFileSync(cap.filePath);
          if (sha256Bytes(bytes) !== cap.sha256) {
            res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Digest mismatch");
            return;
          }
          res.writeHead(200, { "content-type": cap.mediaType }).end(bytes);
        } catch {
          res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
        }
        return;
      }

      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
      return;
    }

    if (req.method === "POST") {
      const headerToken =
        typeof req.headers["x-fieldstation-token"] === "string"
          ? req.headers["x-fieldstation-token"]
          : undefined;
      if (!constantTimeEquals(headerToken, token)) {
        res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      const reqOrigin = req.headers.origin;
      if (reqOrigin !== undefined && reqOrigin !== origin) {
        res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "Cross-origin request refused" }));
        return;
      }
      const fetchSite = req.headers["sec-fetch-site"];
      if (fetchSite !== undefined && fetchSite !== "same-origin" && fetchSite !== "none") {
        res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "Cross-site request refused" }));
        return;
      }

      if (pathname === "/api/decision") {
        const runMutation = async () => {
          const body = await readJsonBody(req);
          const rawDecisions =
            typeof body === "object" && body !== null && Array.isArray((body as { decisions?: unknown }).decisions)
              ? ((body as { decisions: unknown[] }).decisions)
              : null;
          if (rawDecisions === null) {
            throw new Error("Expected decisions array");
          }
          const strOrNull = (val: unknown, field: string): string | null => {
            if (val === null || val === undefined) return null;
            if (typeof val !== "string") throw new Error(`Field ${field} must be a string or null`);
            return val;
          };
          const parsed: TriageDecisionInput[] = rawDecisions.map((item) => {
            if (typeof item !== "object" || item === null || Array.isArray(item)) {
              throw new Error("Malformed decision object");
            }
            const o = item as Record<string, unknown>;
            if (typeof o.findingId !== "string" || o.findingId.trim() === "") {
              throw new Error("Decision missing findingId");
            }
            return {
              findingId: o.findingId,
              validity: strOrNull(o.validity, "validity") as TriageDecisionInput["validity"],
              severity: strOrNull(o.severity, "severity") as TriageDecisionInput["severity"],
              plan: strOrNull(o.plan, "plan") as TriageDecisionInput["plan"],
              dismissalReason: strOrNull(o.dismissalReason, "dismissalReason"),
            };
          });
          const applied = applyTriageDecisions(currentBundle, parsed, options.actorId, now());
          if (applied.updatedCount > 0) {
            const tmpPath = join(runDirReal, `.bundle.${randomBytes(6).toString("hex")}.tmp`);
            try {
              writeFileSync(tmpPath, `${JSON.stringify(applied.bundle, null, 2)}\n`, {
                flag: "wx",
                mode: 0o600,
              });
              renameSync(tmpPath, bundlePathReal);
            } catch (writeErr) {
              rmSync(tmpPath, { force: true });
              throw writeErr;
            }
            currentBundle = applied.bundle;
            decisionsUpdated += applied.updatedCount;
          }
          if (!res.destroyed && !res.writableEnded) {
            res.writeHead(200, { "content-type": "application/json" }).end(
              JSON.stringify({
                ok: true,
                updatedCount: applied.updatedCount,
                bundleSha256: currentBundle.integrity.bundle_sha256,
              }),
            );
          }
        };
        mutationChain = mutationChain.then(runMutation).catch((e) => {
          if (!res.destroyed && !res.writableEnded) {
            const msg = e instanceof Error ? e.message : String(e);
            res.writeHead(400, { "content-type": "application/json" }).end(JSON.stringify({ error: msg }));
          }
        });
        return;
      }

      if (pathname === "/api/finish") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }), () => {
          void shutdown("user");
        });
        return;
      }

      res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ error: "Not found" }));
      return;
    }

    res.writeHead(405).end();
  });

  const shutdown = async (finishedBy: "user" | "closed"): Promise<TriageResult> => {
    if (!settled) {
      settled = true;
      await mutationChain.catch(() => {});
      await new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
      resolveDone({
        bundle: currentBundle,
        decisionsUpdated,
        finishedBy,
      });
    }
    return done;
  };

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (addr === null || typeof addr === "string") {
    server.close();
    throw new Error("Could not bind ephemeral localhost triage server");
  }
  expectedHost = `127.0.0.1:${addr.port}`;
  origin = `http://${expectedHost}`;

  return {
    origin,
    url: `${origin}/?token=${token}`,
    token,
    done,
    close: () => shutdown("closed"),
  };
}
