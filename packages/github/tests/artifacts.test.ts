import assert from "node:assert/strict";
import test from "node:test";
import { buildPrArtifactArgs, publishMarkdownPrArtifact } from "../src/index.ts";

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

test("buildPrArtifactArgs rejects short SHAs and embedded_html names", () => {
  assert.throws(() =>
    buildPrArtifactArgs({
      repo: "acme/shop",
      pr: 12,
      name: "verification-brief",
      markdownPath: "./brief.md",
      commitSha: "abc1234",
    }),
  );
  assert.throws(
    () =>
      buildPrArtifactArgs({
        repo: "acme/shop",
        pr: 12,
        name: "embedded_html_report",
        markdownPath: "./brief.md",
        commitSha: "a".repeat(40),
      }),
    /embedded_html/,
  );
});

test("publishMarkdownPrArtifact parses published URL on success", () => {
  const sha = "a".repeat(40);
  const res = publishMarkdownPrArtifact(
    { repo: "acme/shop", pr: 12, name: "verification-brief", markdownPath: "./brief.md", commitSha: sha },
    () => ({ status: 0, stdout: "Published https://github.com/acme/shop/pull/12/artifacts/99\n", stderr: "" }),
  );
  assert.equal(res.status, "published");
  if (res.status === "published") {
    assert.equal(res.url, "https://github.com/acme/shop/pull/12/artifacts/99");
  }
});

test("publishMarkdownPrArtifact degrades gracefully when gh or gh-pr-artifact or preview is unavailable", () => {
  const input = { repo: "acme/shop", pr: 12, name: "verification-brief", markdownPath: "./brief.md", commitSha: "a".repeat(40) };

  const noGh = publishMarkdownPrArtifact(input, () => ({ status: 1, stdout: "", stderr: "", errorCode: "ENOENT" }));
  assert.equal(noGh.status, "skipped");
  if (noGh.status === "skipped") assert.match(noGh.reason, /gh.*not installed/i);

  const noExt = publishMarkdownPrArtifact(input, () => ({ status: 1, stdout: "", stderr: 'unknown command "pr-artifact" for "gh"' }));
  assert.equal(noExt.status, "skipped");
  if (noExt.status === "skipped") assert.match(noExt.reason, /gh-pr-artifact.*not installed/i);

  const noPreview = publishMarkdownPrArtifact(input, () => ({ status: 1, stdout: "", stderr: "HTTP 404: PR Artifacts preview not enabled" }));
  assert.equal(noPreview.status, "skipped");
  if (noPreview.status === "skipped") assert.match(noPreview.reason, /preview is unavailable/i);
});
