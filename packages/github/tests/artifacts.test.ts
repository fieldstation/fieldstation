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

test("buildPrArtifactArgs blocks flag injection, # delimiters, bad repo segments, and embedded_html anywhere", () => {
  const sha = "a".repeat(40);
  assert.throws(
    () => buildPrArtifactArgs({ repo: "acme/..", pr: 12, name: "brief", markdownPath: "./b.md", commitSha: sha }),
    /Invalid GitHub repo/,
  );
  assert.throws(
    () => buildPrArtifactArgs({ repo: "-acme/shop", pr: 12, name: "brief", markdownPath: "./b.md", commitSha: sha }),
    /Invalid GitHub repo/,
  );
  assert.throws(
    () => buildPrArtifactArgs({ repo: "acme/shop", pr: 12, name: "brief", markdownPath: "-evil.md", commitSha: sha }),
    /must not start with/,
  );
  assert.throws(
    () => buildPrArtifactArgs({ repo: "acme/shop", pr: 12, name: "brief", markdownPath: "./a#b.md", commitSha: sha }),
    /must not contain '#'/i,
  );
  assert.throws(
    () =>
      buildPrArtifactArgs({
        repo: "acme/shop",
        pr: 12,
        name: "brief",
        markdownPath: "./b.md",
        commitSha: sha,
        attachments: [{ filePath: "--flag" }],
      }),
    /must not start with/,
  );
  assert.throws(
    () =>
      buildPrArtifactArgs({
        repo: "acme/shop",
        pr: 12,
        name: "brief",
        markdownPath: "./b.md",
        commitSha: sha,
        attachments: [{ filePath: "./shot.png", altText: "Use ghp_1234567890abcdefghij1234567890" }],
      }),
    /secrets/,
  );
});

test("publishMarkdownPrArtifact scopes URL extraction to stdout and target repo, and forwards token", () => {
  const sha = "a".repeat(40);
  let capturedToken: string | undefined;
  const res = publishMarkdownPrArtifact(
    { repo: "acme/shop", pr: 12, name: "brief", markdownPath: "./b.md", commitSha: sha, token: "ghs_testtok" },
    (_args, options) => {
      capturedToken = options?.token;
      return {
        status: 0,
        stdout: "Published https://github.com/evil/repo/pull/12/artifacts/1\n",
        stderr: "https://github.com/acme/shop/pull/12/artifacts/999\n",
      };
    },
  );
  assert.equal(capturedToken, "ghs_testtok");
  assert.equal(res.status, "published");
  // Neither the wrong-repo stdout URL nor the stderr URL should be accepted
  if (res.status === "published") {
    assert.equal(res.url, null);
  }
});
