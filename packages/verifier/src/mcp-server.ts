// Agent-agnostic credential-blind MCP server (JSON-RPC 2.0 over stdio).
//
// Any MCP-capable coding agent (Claude Code, Codex, Gemini CLI, OpenCode, or a
// custom client) connects to this narrow tool surface over stdio.
//
// Security & trust invariants:
// - Never exposes raw cookies, auth headers, keyring values, or withheld screenshots.
// - Never exposes GitHub publish tools or human sufficiency judgment tools.
// - Validates cited `evidence_hashes` against Fieldstation's own harness captures.
// - Records explicit `seen` | `inferred` | `own-tools` basis and unresolved limits.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  changeVerified,
  computeGuarantees,
  sealEvidenceBundle,
  type BundleCheckOutcome,
  type BundleEvidenceBasis,
  type ConfinementKind,
  type ExecutorKind,
  type ReviewDepth,
  type RiskTier,
  type VerificationEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "@fieldstationsh/core";

import type { BrowserDriver } from "./harness/browser-harness.ts";
import { buildRunNotes, sanitizeNoteText, type RunNotesManifest } from "./run-notes.ts";

function readVerifierVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      version?: unknown;
    };
    if (typeof pkg.version === "string" && /^\d+\.\d+\.\d+/.test(pkg.version)) {
      return pkg.version;
    }
  } catch {
    // Fall back below.
  }
  return "0.3.0";
}

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const MCP_SERVER_NAME = "fieldstation";
export const MCP_SERVER_VERSION: string = readVerifierVersion();

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface RecordedCheck {
  readonly id: string;
  readonly text: string;
  readonly text_hash: string;
  readonly source: "ticket" | "cover-note" | "proposed";
  readonly outcome: BundleCheckOutcome;
  readonly basis: BundleEvidenceBasis;
  readonly evidence_hashes: readonly string[];
  readonly reason: string;
}

export interface RecordedLimit {
  readonly id: string;
  readonly summary: string;
  readonly summary_hash: string;
}

export interface RecordedFinding {
  readonly id: string;
  readonly title: string;
  readonly title_hash: string;
  readonly check_id: string | null;
  readonly basis: BundleEvidenceBasis;
  readonly evidence_hashes: readonly string[];
  readonly summary: string;
}

export interface JsonRpcRequest {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string };
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

const VALID_SOURCES = new Set(["ticket", "cover-note", "proposed"]);
const VALID_OUTCOMES = new Set(["passed", "failed", "blocked", "unknown"]);
const VALID_BASES = new Set(["seen", "inferred", "own-tools"]);
const SAFE_ID_SLUG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export const FIELDSTATION_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "navigate",
    description: "Navigate the credential-blind browser to an allowlisted http(s) URL.",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string" } },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "snapshot",
    description: "Capture a redacted text & interactive element snapshot plus observed build SHA.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "click",
    description: "Click a CSS selector on the current page.",
    inputSchema: {
      type: "object",
      properties: { selector: { type: "string" } },
      required: ["selector"],
      additionalProperties: false,
    },
  },
  {
    name: "type",
    description: "Focus a CSS selector and insert text via Chromium input events.",
    inputSchema: {
      type: "object",
      properties: { selector: { type: "string" }, text: { type: "string" } },
      required: ["selector", "text"],
      additionalProperties: false,
    },
  },
  {
    name: "press",
    description: "Press a keyboard key (e.g. Enter, Tab, Escape).",
    inputSchema: {
      type: "object",
      properties: { key: { type: "string" } },
      required: ["key"],
      additionalProperties: false,
    },
  },
  {
    name: "screenshot",
    description:
      "Capture a Fieldstation-owned PNG screenshot. Withholds pixels if page displays a session secret.",
    inputSchema: {
      type: "object",
      properties: { label: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "console_logs",
    description: "Read redacted browser console entries captured so far.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "network_summary",
    description: "Read redacted network request/status summaries (zero cookies or auth headers).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "report_check",
    description:
      "Report a verification check outcome with explicit basis (seen, inferred, or own-tools) and capture hashes.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        text: { type: "string" },
        source: { type: "string", enum: ["ticket", "cover-note", "proposed"] },
        outcome: { type: "string", enum: ["passed", "failed", "blocked", "unknown"] },
        basis: { type: "string", enum: ["seen", "inferred", "own-tools"] },
        evidence_hashes: { type: "array", items: { type: "string" } },
        reason: { type: "string" },
      },
      required: ["id", "text", "outcome", "basis", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "report_limit",
    description: "Report something the run could not establish (auth wall, missing state, etc.).",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" }, summary: { type: "string" } },
      required: ["id", "summary"],
      additionalProperties: false,
    },
  },
  {
    name: "report_finding",
    description: "Report a behavioral defect observed in the application (never sets human decision).",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        title: { type: "string" },
        check_id: { type: "string" },
        basis: { type: "string", enum: ["seen", "inferred", "own-tools"] },
        evidence_hashes: { type: "array", items: { type: "string" } },
        summary: { type: "string" },
      },
      required: ["id", "title", "basis", "summary"],
      additionalProperties: false,
    },
  },
];

export interface BuildBundleOptions {
  readonly change: {
    readonly host: string;
    readonly repo: string;
    readonly pr: number;
    readonly head_sha: string | null;
  };
  readonly runKind?: "review" | "retest" | "follow-up" | "comparison";
  readonly follows?: string | null;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly end: string;
  readonly executorKind: ExecutorKind;
  readonly model: string | null;
  readonly confinement: ConfinementKind;
  readonly ownAgent: boolean;
  readonly initiatedBy: {
    readonly actor_id: string;
    readonly github_login_hash: string | null;
    readonly is_pr_author: boolean | null;
  };
  readonly riskAndScope: {
    readonly depth: ReviewDepth | null;
    readonly tier: RiskTier | null;
    readonly matched_areas: readonly { readonly name: string; readonly risk: RiskTier }[];
    readonly skipped_reason: string | null;
  };
}

/**
 * Agent-agnostic credential-blind MCP server wrapping a `BrowserDriver`.
 * Tracks structured checks, limits, and findings and seals `fieldstation-evidence/1`.
 */
export class FieldstationMcpServer {
  readonly #driver: BrowserDriver;
  readonly #checks = new Map<string, RecordedCheck>();
  readonly #limits = new Map<string, RecordedLimit>();
  readonly #findings = new Map<string, RecordedFinding>();
  #clientInfo: { readonly name: string; readonly version: string } | null = null;

  constructor(driver: BrowserDriver) {
    this.#driver = driver;
  }

  get clientInfo(): { readonly name: string; readonly version: string } | null {
    return this.#clientInfo;
  }

  checks(): readonly RecordedCheck[] {
    return [...this.#checks.values()];
  }

  limits(): readonly RecordedLimit[] {
    return [...this.#limits.values()];
  }

  findings(): readonly RecordedFinding[] {
    return [...this.#findings.values()];
  }

  /**
   * Builds a strictly local-only redacted `fieldstation-notes/1` sidecar whose
   * plain-English titles/texts/summaries match the hashes sealed in `bundle.json`.
   */
  buildNotes(): RunNotesManifest {
    return buildRunNotes({
      runId: this.#driver.runId,
      checks: this.checks().map((c) => ({ id: c.id, text: c.text, reason: c.reason })),
      limits: this.limits().map((l) => ({ id: l.id, summary: l.summary })),
      findings: this.findings().map((f) => ({
        id: f.id,
        title: f.title,
        summary: f.summary,
        check_id: f.check_id,
        evidence_hashes: f.evidence_hashes,
      })),
      redactText: this.#driver.redactText ? (t) => this.#driver.redactText!(t) : undefined,
    });
  }

  /** Handles one MCP JSON-RPC 2.0 request. Returns `null` for notifications (no `id`). */
  async handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (req.id === undefined) return null;
    const id = req.id;

    if (req.method === "initialize") {
      const info = req.params?.clientInfo as { name?: unknown; version?: unknown } | undefined;
      if (typeof info?.name === "string") {
        this.#clientInfo = {
          name: info.name,
          version: typeof info.version === "string" ? info.version : "unknown",
        };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: MCP_SERVER_NAME, version: MCP_SERVER_VERSION },
        },
      };
    }

    if (req.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: FIELDSTATION_MCP_TOOLS } };
    }

    if (req.method === "tools/call") {
      const name = typeof req.params?.name === "string" ? req.params.name : "";
      const args =
        typeof req.params?.arguments === "object" &&
        req.params.arguments !== null &&
        !Array.isArray(req.params.arguments)
          ? (req.params.arguments as Record<string, unknown>)
          : {};
      try {
        const payload = await this.#callTool(name, args);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(payload) }],
            isError: false,
          },
        };
      } catch (err) {
        const raw = err instanceof Error ? err.message : String(err);
        const safe = this.#driver.redactText ? this.#driver.redactText(raw) : raw;
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: safe }],
            isError: true,
          },
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Unknown MCP method: ${req.method}` },
    };
  }

  /** Serves line-delimited JSON-RPC MCP requests over stdio streams until EOF. */
  async serveStdio(input: Readable, output: Writable): Promise<void> {
    const rl = createInterface({ input, crlfDelay: Infinity });
    for await (const rawLine of rl) {
      const line = rawLine.trim();
      if (line === "") continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line) as unknown;
      } catch {
        const errResp: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Invalid JSON" },
        };
        output.write(`${JSON.stringify(errResp)}\n`);
        continue;
      }
      if (
        typeof parsed !== "object" ||
        parsed === null ||
        Array.isArray(parsed) ||
        typeof (parsed as { method?: unknown }).method !== "string"
      ) {
        const errResp: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid Request" },
        };
        output.write(`${JSON.stringify(errResp)}\n`);
        continue;
      }
      const resp = await this.handleRequest(parsed as JsonRpcRequest);
      if (resp !== null) {
        output.write(`${JSON.stringify(resp)}\n`);
      }
    }
  }

  /**
   * Builds and seals a zero-secret `fieldstation-evidence/1` bundle from the
   * harness's observed build state, captures, guarantees, and reported checks/limits/findings.
   */
  sealBundle(options: BuildBundleOptions): VerificationEvidenceBundle {
    const build = this.#driver.buildSummary();
    const checks = this.checks();
    const limits = this.limits();
    const findings = this.findings();
    const isReview = (options.runKind ?? "review") === "review";

    const guarantees = computeGuarantees({
      confinement: options.confinement,
      ownAgent: options.ownAgent,
      harnessCaptures: this.#driver.captures().length,
      hiddenCredentialCount: this.#driver.hiddenCredentialCount,
    });

    const rawVerified = changeVerified(
      isReview,
      options.end,
      checks.map((c) => ({ outcome: c.outcome, basis: c.basis })),
    );
    // Hard Invariant #2 & #3: unknown/changed/unserved builds never coerce into `change_verified: true`.
    const verified =
      rawVerified === true && (build.build_state !== "known" || build.pr_head_served !== true)
        ? false
        : rawVerified;

    const body: VerificationEvidenceBundleBody = {
      schema: EVIDENCE_BUNDLE_SCHEMA,
      exported_at: options.endedAt,
      change: {
        host: options.change.host,
        repo: options.change.repo,
        pr: options.change.pr,
        head_sha: options.change.head_sha,
        checked_sha: build.checked_sha,
        build_state: build.build_state,
        pr_head_served: build.pr_head_served,
      },
      run: {
        id: this.#driver.runId,
        kind: options.runKind ?? "review",
        follows: options.follows ?? null,
        started_at: options.startedAt,
        ended_at: options.endedAt,
        end: options.end,
        change_verified: verified,
      },
      execution: {
        executor_kind: options.executorKind,
        model: options.model,
        confinement: options.confinement,
        guarantees,
        initiated_by: options.initiatedBy,
      },
      risk_and_scope: options.riskAndScope,
      checks: checks.map((c) => ({
        id: c.id,
        text_hash: c.text_hash,
        source: c.source,
        outcome: c.outcome,
        basis: c.basis,
        evidence_hashes: c.evidence_hashes,
      })),
      limits: limits.map((l) => ({
        id: l.id,
        summary_hash: l.summary_hash,
      })),
      findings: findings.map((f) => ({
        id: f.id,
        title_hash: f.title_hash,
        check_id: f.check_id,
        basis: f.basis,
        withdrawn_by_agent: false,
        evidence_hashes: f.evidence_hashes,
        retests: [],
        // Models propose; humans decide. Never populated by an agent run.
        human_decision: null,
      })),
      // Human-gated publishing: an agent run never posts to GitHub.
      human_post: null,
    };

    return sealEvidenceBundle(body, sha256Hex, true);
  }

  async #callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    switch (name) {
      case "navigate": {
        const url = requireString(args.url, "url");
        return this.#driver.navigate(url);
      }
      case "snapshot":
        return this.#driver.snapshot();
      case "click": {
        const selector = requireString(args.selector, "selector");
        return this.#driver.click(selector);
      }
      case "type": {
        const selector = requireString(args.selector, "selector");
        const text = requireString(args.text, "text");
        return this.#driver.type(selector, text);
      }
      case "press": {
        const key = requireString(args.key, "key");
        return this.#driver.press(key);
      }
      case "screenshot": {
        const label = typeof args.label === "string" ? args.label : undefined;
        return this.#driver.screenshot(label);
      }
      case "console_logs":
        return { entries: this.#driver.consoleLogs() };
      case "network_summary":
        return { requests: this.#driver.networkSummary() };
      case "report_check":
        return this.#recordCheck(args);
      case "report_limit":
        return this.#recordLimit(args);
      case "report_finding":
        return this.#recordFinding(args);
      default:
        throw new Error(`Tool ${JSON.stringify(name)} is not exposed by Fieldstation's credential-blind MCP fence`);
    }
  }

  #validateEvidenceHashes(raw: unknown): readonly string[] {
    if (raw === undefined) return [];
    if (!Array.isArray(raw) || !raw.every((x) => typeof x === "string")) {
      throw new Error("evidence_hashes must be an array of SHA-256 capture hashes");
    }
    const publishable = new Map(this.#driver.captures().map((c) => [c.sha256, c]));
    for (const h of raw) {
      const cap = publishable.get(h);
      if (cap === undefined) {
        throw new Error(
          `Unknown capture hash ${h}: only Fieldstation harness captures from this run may be cited`,
        );
      }
      if (cap.withheldReason !== null) {
        throw new Error(
          `Capture ${h.slice(0, 12)} was withheld (${cap.withheldReason}) and cannot be cited as publishable evidence`,
        );
      }
    }
    return [...new Set(raw)];
  }

  #recordCheck(args: Record<string, unknown>): { readonly recorded: true; readonly id: string } {
    const id = requireSafeId(args.id, "id");
    const text = requireString(args.text, "text");
    const reason = requireString(args.reason, "reason");
    const source = typeof args.source === "string" ? args.source : "ticket";
    if (!VALID_SOURCES.has(source)) {
      throw new Error(`Invalid check source: ${source}`);
    }
    const outcome = requireString(args.outcome, "outcome");
    if (!VALID_OUTCOMES.has(outcome)) {
      throw new Error(`Invalid check outcome: ${outcome}`);
    }
    const basis = requireString(args.basis, "basis");
    if (!VALID_BASES.has(basis)) {
      throw new Error(`Invalid check basis: ${basis}`);
    }
    const evidenceHashes = this.#validateEvidenceHashes(args.evidence_hashes);

    // An inferred check may never report passed (matches legacy trust invariant).
    if (basis === "inferred" && outcome === "passed") {
      throw new Error(
        'Cannot report outcome "passed" with basis "inferred": a pass must be observed ("seen") in the browser',
      );
    }

    const redactText = this.#driver.redactText ? (t: string) => this.#driver.redactText!(t) : undefined;
    const cleanText = sanitizeNoteText(text, { redactText, maxChars: 300 });
    const cleanReason = sanitizeNoteText(reason, { redactText, maxChars: 2_000 });

    this.#checks.set(id, {
      id,
      text: cleanText,
      text_hash: sha256Hex(cleanText),
      source: source as RecordedCheck["source"],
      outcome: outcome as BundleCheckOutcome,
      basis: basis as BundleEvidenceBasis,
      evidence_hashes: evidenceHashes,
      reason: cleanReason,
    });
    return { recorded: true, id };
  }

  #recordLimit(args: Record<string, unknown>): { readonly recorded: true; readonly id: string } {
    const id = requireSafeId(args.id, "id");
    const summary = requireString(args.summary, "summary");
    const redactText = this.#driver.redactText ? (t: string) => this.#driver.redactText!(t) : undefined;
    const cleanSummary = sanitizeNoteText(summary, { redactText, maxChars: 2_000 });
    this.#limits.set(id, { id, summary: cleanSummary, summary_hash: sha256Hex(cleanSummary) });
    return { recorded: true, id };
  }

  #recordFinding(args: Record<string, unknown>): { readonly recorded: true; readonly id: string } {
    const id = requireSafeId(args.id, "id");
    const title = requireString(args.title, "title");
    const summary = requireString(args.summary, "summary");
    const basis = requireString(args.basis, "basis");
    if (!VALID_BASES.has(basis)) {
      throw new Error(`Invalid finding basis: ${basis}`);
    }
    const checkId =
      typeof args.check_id === "string" && args.check_id !== ""
        ? requireSafeId(args.check_id, "check_id")
        : null;
    const evidenceHashes = this.#validateEvidenceHashes(args.evidence_hashes);
    const redactText = this.#driver.redactText ? (t: string) => this.#driver.redactText!(t) : undefined;
    const cleanTitle = sanitizeNoteText(title, { redactText, maxChars: 300 });
    const cleanSummary = sanitizeNoteText(summary, { redactText, maxChars: 2_000 });

    this.#findings.set(id, {
      id,
      title: cleanTitle,
      title_hash: sha256Hex(cleanTitle),
      check_id: checkId,
      basis: basis as BundleEvidenceBasis,
      evidence_hashes: evidenceHashes,
      summary: cleanSummary,
    });
    return { recorded: true, id };
  }
}

function requireSafeId(val: unknown, name: string): string {
  const s = requireString(val, name);
  if (!SAFE_ID_SLUG.test(s)) {
    throw new Error(
      `Invalid ${name} ${JSON.stringify(s)}: expected letters, digits, '.', '_', or '-' (max 64 chars, no @-mentions or spaces)`,
    );
  }
  return s;
}

function requireString(val: unknown, name: string): string {
  if (typeof val !== "string" || val.trim() === "") {
    throw new Error(`Missing or empty string parameter: ${name}`);
  }
  return val;
}
