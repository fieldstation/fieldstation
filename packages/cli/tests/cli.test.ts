import assert from "node:assert/strict";
import test from "node:test";
import { runCli } from "../src/main.ts";
import { parseOutputTier, sanitizeGitHubMentions } from "../src/output.ts";

test("parseOutputTier selects human, agent, and full cleanly", () => {
  assert.equal(parseOutputTier([]), "human");
  assert.equal(parseOutputTier(["--json"]), "agent");
  assert.equal(parseOutputTier(["--full"]), "full");
});

test("sanitizeGitHubMentions wraps @login in backticks without mangling emails", () => {
  assert.equal(
    sanitizeGitHubMentions("Posted by @zhongruige (contact user@example.com)"),
    "Posted by `zhongruige` (contact user@example.com)",
  );
});

test("fst --help prints unified usage and exits 0", () => {
  const res = runCli(["--help"]);
  assert.equal(res.code, 0);
  assert.match(res.stdout, /Fieldstation \(fst\)/);
  assert.match(res.stdout, /--json/);
  assert.match(res.stdout, /--full/);
});
