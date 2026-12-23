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

  test("surfaces commit signature verification across --json, --full, and default brief without changing verdicts", () => {
    const at = { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:00:00Z" } as const;
    const makeLedger = (verification?: { readonly verified: boolean | "unknown"; readonly reason: string }) =>
      buildLedger(
        {
          change: { host: "github.com", owner: "acme", repo: "shop", number: 19 },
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
                {
                  type: "commit",
                  sha: SHA_2,
                  tree: TREE,
                  parents: [BASE],
                  at: { basis: "producer-reported", time: "2026-12-17T09:30:00Z" },
                  ...(verification !== undefined ? { verification } : {}),
                },
              ],
              unreached: [],
            },
          ],
        },
        { sha256Hex, recordedBy: "test" },
      );

    const signedLedger = makeLedger({ verified: true, reason: "valid" });
    const unsignedLedger = makeLedger({ verified: false, reason: "unsigned" });
    const expiredKeyLedger = makeLedger({ verified: false, reason: "expired_key" });
    const missingLedger = makeLedger(undefined);

    assert.deepEqual(buildAgentBrief(signedLedger).headSignature, { verified: true, reason: "valid" });
    assert.equal(buildAgentBrief(signedLedger).landedSignature, null);
    assert.deepEqual(buildAgentBrief(unsignedLedger).headSignature, { verified: false, reason: "unsigned" });
    assert.deepEqual(buildAgentBrief(expiredKeyLedger).headSignature, { verified: false, reason: "expired_key" });
    assert.deepEqual(buildAgentBrief(missingLedger).headSignature, { verified: "unknown", reason: "unknown" });

    // Strictly informational: attention items are identical regardless of commit signature status
    assert.deepEqual(buildAgentBrief(signedLedger).attention, buildAgentBrief(unsignedLedger).attention);
    assert.deepEqual(buildAgentBrief(signedLedger).attention, buildAgentBrief(missingLedger).attention);

    const signedHuman = formatLedgerOutput(signedLedger, { tier: "human" }).text;
    assert.match(signedHuman, /\*\*Head:\*\* `bbbbbbb` · signed/);
    assert.match(signedHuman, /\*\*Head signature \(informational\):\*\* `verified` \(`valid`\)/);

    const unsignedHuman = formatLedgerOutput(unsignedLedger, { tier: "human" }).text;
    assert.match(unsignedHuman, /\*\*Head:\*\* `bbbbbbb` · unsigned/);
    assert.match(unsignedHuman, /\*\*Head signature \(informational\):\*\* `unverified` \(`unsigned`\)/);

    const expiredHuman = formatLedgerOutput(expiredKeyLedger, { tier: "human" }).text;
    assert.match(expiredHuman, /\*\*Head:\*\* `bbbbbbb` · unverified/);
    assert.match(expiredHuman, /\*\*Head signature \(informational\):\*\* `unverified` \(`expired_key`\)/);

    const missingHuman = formatLedgerOutput(missingLedger, { tier: "human" }).text;
    assert.doesNotMatch(missingHuman, /· signed|· unsigned|· unverified/);
    assert.match(missingHuman, /\*\*Head signature \(informational\):\*\* `unknown`/);

    const signedFull = formatLedgerOutput(signedLedger, { tier: "full" }).text;
    assert.match(signedFull, /signature `verified` \(`valid`\)/);

    // Merged PR surfaces both headSignature and landedSignature in --json, default human, and --full
    const mergedLedger = buildLedger(
      {
        change: { host: "github.com", owner: "acme", repo: "shop", number: 20 },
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
              {
                type: "commit",
                sha: SHA_2,
                tree: TREE,
                parents: [BASE],
                at: { basis: "producer-reported", time: "2026-12-17T09:30:00Z" },
                verification: { verified: true, reason: "valid" },
              },
              {
                type: "commit",
                sha: SHA_1,
                tree: TREE,
                parents: [BASE],
                at: { basis: "producer-reported", time: "2026-12-17T10:04:00Z" },
                verification: { verified: false, reason: "unsigned" },
              },
              {
                type: "merge",
                id: "mg-20",
                by: "act-000000000001",
                headAtMerge: SHA_2,
                landed: SHA_1,
                method: "squash",
                relation: "patch-equivalent-established",
                at,
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex, recordedBy: "test" },
    );
    const mergedAgent = buildAgentBrief(mergedLedger);
    assert.deepEqual(mergedAgent.headSignature, { verified: true, reason: "valid" });
    assert.deepEqual(mergedAgent.landedSignature, { verified: false, reason: "unsigned" });
    assert.deepEqual(mergedAgent.landed, {
      sha: SHA_1,
      method: "squash",
      relation: "patch-equivalent-established",
    });

    const mergedHuman = formatLedgerOutput(mergedLedger, { tier: "human" }).text;
    assert.match(mergedHuman, /\*\*Head:\*\* `bbbbbbb` · signed → \*\*Landed:\*\* `aaaaaaa`/);
    assert.match(mergedHuman, /Merged head SHA:\*\* `b{40}` \(signature: `verified` \(`valid`\)\)/);
    assert.match(mergedHuman, /Landed commit SHA:\*\* `a{40}` \(method: `squash`, relation: `patch-equivalent-established`, signature: `unverified` \(`unsigned`\)\)/);

    const mergedFull = formatLedgerOutput(mergedLedger, { tier: "full" }).text;
    assert.match(mergedFull, /signature `verified` \(`valid`\)/);
    assert.match(mergedFull, /signature `unverified` \(`unsigned`\)/);
  });
});
