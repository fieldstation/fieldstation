import assert from "node:assert/strict";
import test from "node:test";
import { buildPrArtifactArgs } from "../src/index.ts";

test("buildPrArtifactArgs builds Markdown generic publish args with attachments", () => {
  const sha = "f".repeat(40);
  const args = buildPrArtifactArgs({
    repo: "acme/shop",
    pr: 12,
    name: "behavioral-proof",
    markdownPath: "./proof.md",
    commitSha: sha,
    attachments: [{ filePath: "./shot.png", altText: "Checkout defect" }],
  });
  assert.deepEqual(args, [
    "pr-artifact",
    "publish",
    "-R",
    "acme/shop",
    "12",
    "./proof.md#behavioral-proof",
    "--type",
    "generic",
    "--commit",
    sha,
    "--attach",
    "./shot.png#Checkout defect",
  ]);
});

test("buildPrArtifactArgs rejects short SHAs", () => {
  assert.throws(() =>
    buildPrArtifactArgs({
      repo: "acme/shop",
      pr: 12,
      name: "verification-brief",
      markdownPath: "./brief.md",
      commitSha: "abc1234",
    }),
  );
});
