import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { buildLedger, type CollectedInput } from "@fieldstationsh/core";
import { noGovernedInputs, sha256Hex } from "@fieldstationsh/github";

import { buildAgentBrief, formatLedgerOutput } from "../src/brief-format.ts";

const SHA_1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BASE = "0000000000000000000000000000000000000000";
const TREE = "1111111111111111111111111111111111111111";

function buildManyChecksLedger() {
  const at = { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:00:00Z" } as const;
  const checks = Array.from({ length: 12 }, (_, i) => ({
    type: "evidence" as const,
    id: `cr-${100 + i}`,
    kind: "check-run" as const,
    name: `job-${String(i + 1).padStart(2, "0")}`,
    outcome: i === 0 ? ("failure" as const) : ("success" as const),
    asserts: `Check job-${i + 1}`,
    run: { source: "actions" as const, event: "pull_request", sha: SHA_2, suite: "1" },
    producer: { identifiedBy: "platform" as const, name: "github-actions", runner: "repo-workflow" as const },
    poster: null,
    locator: `https://github.com/acme/shop/runs/${100 + i}`,
    contentHash: sha256Hex(`job-${i + 1}`),
    at,
  }));

  const input: CollectedInput = {
    change: { host: "github.com", owner: "acme", repo: "shop", number: 7 },
    tenant: { id: "acme", governed: noGovernedInputs },
    steps: [
      {
        kind: "collection",
        id: "run-000000000001",
        start: "2026-12-17T10:05:00Z",
        end: "2026-12-17T10:05:05Z",
        head: SHA_2,
        found: [
          { type: "actor", id: "act-000000000001", account: "user", app: null },
          { type: "actor", id: "act-000000000002", account: "user", app: null },
          {
            type: "participant",
            id: "pa-author",
            role: "author",
            actor: "act-000000000001",
            source: "platform",
            detail: "PR author",
            at,
          },
          { type: "commit", sha: SHA_1, tree: TREE, parents: [BASE], at: { basis: "producer-reported", time: "2026-12-17T09:00:00Z" } },
          { type: "commit", sha: SHA_2, tree: TREE, parents: [SHA_1], at: { basis: "producer-reported", time: "2026-12-17T09:30:00Z" } },
          ...checks,
          {
            type: "review",
            id: "rv-1",
            reviewer: "act-000000000002",
            state: "approved",
            commit: SHA_1,
            dismisses: null,
            dismissedBy: null,
            at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T09:15:00Z" },
          },
        ],
        unreached: [],
      },
    ],
  };

  return buildLedger(input, { sha256Hex, recordedBy: "test" });
}

describe("brief-format bounds, determinism, and sanitization", () => {
  test("buildAgentBrief caps lists and records truncated counts deterministically", () => {
    const ledger = buildManyChecksLedger();
    const bounded = buildAgentBrief(ledger, { maxChecks: 3, maxNotKnown: 2 });
    assert.equal(bounded.ci.total, 12);
    assert.equal(bounded.ci.passed, 11);
    assert.equal(bounded.ci.failed, 1);
    assert.equal(bounded.ci.checks.length, 3);
    assert.equal(bounded.truncated?.checks, 9);
    assert.ok(bounded.notKnown.length <= 2);

    const a = formatLedgerOutput(ledger, { tier: "agent", bounds: { maxChecks: 3 } });
    const b = formatLedgerOutput(ledger, { tier: "agent", bounds: { maxChecks: 3 } });
    assert.equal(a.text, b.text);
  });

  test("human tier wraps details, backticks logins, and keeps zero bare @mentions even with many checks", () => {
    const ledger = buildManyChecksLedger();
    const names = new Map([
      ["act-000000000001", { login: "alice" }],
      ["act-000000000002", { login: "bob" }],
    ]);
    const res = formatLedgerOutput(ledger, { tier: "human", names });
    assert.equal(res.kind, "handoff");
    assert.match(res.text, /`bob`/);
    assert.match(res.text, /<details>/);
    assert.match(res.text, /<summary>Details: SHAs, timeline & unknowns/);
    assert.equal(/(?<![A-Za-z0-9_`])@[A-Za-z0-9]/.test(res.text), false);
    const visibleLines = res.text.replace(/<details>[\s\S]*?<\/details>/g, "<details>...</details>").trimEnd().split("\n");
    assert.ok(visibleLines.length <= 28, `expected <= 28 visible lines, got ${visibleLines.length}`);
  });

  test("escapes untrusted check names with backticks, newlines, and HTML comments without code-span breakout", () => {
    const at = { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:00:00Z" } as const;
    const hostileName = "ci`<!-- fieldstation:brief:ci -->\n@victim";
    const ledger = buildLedger(
      {
        change: { host: "github.com", owner: "acme", repo: "shop", number: 7 },
        tenant: { id: "acme", governed: noGovernedInputs },
        steps: [
          {
            kind: "collection",
            id: "run-000000000001",
            start: "2026-12-17T10:05:00Z",
            end: "2026-12-17T10:05:05Z",
            head: SHA_2,
            found: [
              { type: "actor", id: "act-000000000001", account: "user", app: null },
              { type: "participant", id: "pa-author", role: "author", actor: "act-000000000001", source: "platform", detail: "PR author", at },
              { type: "commit", sha: SHA_2, tree: TREE, parents: [BASE], at: { basis: "producer-reported", time: "2026-12-17T09:30:00Z" } },
              {
                type: "evidence",
                id: "cr-evil",
                kind: "check-run",
                name: hostileName,
                outcome: "failure",
                asserts: "Check failed",
                run: { source: "actions", event: "pull_request", sha: SHA_2, suite: "1" },
                producer: { identifiedBy: "platform", name: "github-actions", runner: "repo-workflow" },
                poster: null,
                locator: "https://github.com/acme/shop/runs/99",
                contentHash: sha256Hex("evil"),
                at,
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex, recordedBy: "test" },
    );

    const res = formatLedgerOutput(ledger, { tier: "human" });
    // Wrapped in double-backtick fence (not single) and newline folded, so no bare @victim or unquoted marker
    assert.match(res.text, /``ci`<!-- fieldstation:brief:ci --> @victim``/);
  });
});
