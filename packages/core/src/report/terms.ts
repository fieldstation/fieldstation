// One-line meanings for the exact values a report can show, for its "Terms used"
// section (docs/auditor-report.md). The values are ADR 0003's, 0004's, and 0005's
// spellings; a report always shows them verbatim, and a gloss sits beside them,
// never in their place. A value with no entry here fails the renderer's tests.

export const terms: Readonly<Record<string, string>> = {
  // Shared
  unknown: 'Not established by anything recorded. Never a guess in either direction.',
  yes: 'Established, on the basis stated beside it.',
  no: 'Established as not so, on the basis stated beside it.',

  // Obligation authority (ADR 0004)
  'approved-requirement': "A requirement whose authorization is in the ledger: under a governed rule, for this version's content hash, by a human who holds the rule's role and isn't the PR author or an established prompter.",
  'approved-policy': "A policy in the governed inputs matched the paths a revision changes. Policies are approved with the governed inputs, so it needs no authorization of its own.",
  'proposed-extraction': 'Proposed from a source by a model. Never authoritative.',
  'suggested-risk-question': 'A question suggested about risk. Never authoritative.',

  // Claim
  'reported-pass': 'Someone or something reported the obligation as met. A report, not proof.',
  'reported-failure': 'Someone or something reported the obligation as not met, or evidence offered for it failed.',
  unaddressed: 'No claim about the obligation is recorded.',
  'blocked-or-not-assessed': 'Reported as blocked, or as not assessed.',

  // Evidence basis
  'approved-trusted-check-result': 'A result from a check run by a runner the repository under review can\'t instruct, under a trust rule the tenant governs. It proves what the check asserts, not the criterion.',
  'artifact-with-claim': 'Evidence was supplied with the claim, such as a check run from a workflow the repository controls.',
  'assertion-only': 'Stated, but nothing was supplied to show it.',
  none: 'No claim and no evidence.',

  // Provenance
  established: 'The platform identifies who or what produced the evidence.',
  claimed: 'Only the uploader says who produced the evidence.',

  // Policies (ADR 0006, 2026-10-15 amendment)
  applies: "The policy's obligation, itself or through the parts it was split into, is in the state the answer describes, at merge or at the current head: its selector matched what a head revision changes.",
  'does-not-apply': 'Every head up to the one the answer describes, merged or current, has a complete list of changed paths, and none matched the policy.',

  // CI-config edit (ADR 0007, 2026-10-14 and 2026-10-15 amendments)
  'edits-ci-config': "The change the evidence ran on edits a CI-config file against the merge base: one under .github/workflows/, for a repo workflow, or one a governed CI-config entry covering the evidence names. So it can change the CI that produced the evidence.",
  'no-ci-config-edit': "A complete list of the paths the change edits against the merge base has none of the evidence's CI-config paths. Neither a repo workflow nor a commit status is trusted, so no dimension changes.",

  // Revision applicability
  'match-established': 'The platform establishes the evidence ran on the commit assessed: a push run of it, or a check run attached to it.',
  'mismatch-established': "The evidence isn't for the commit assessed: the platform places it on another commit or on a merge of another head, or a commit status's poster attached it to another commit.",

  // Sufficiency
  'human-confirmed-in-scope': 'An actor whose human fact is yes confirmed the evidence suffices, within a stated scope, for this commit.',
  'needs-review': 'A judgment of sufficiency is still open.',
  insufficient: 'A recorded judgment says the evidence doesn\'t suffice.',

  // Summary labels (derived for display only; ADR 0004)
  observed: 'Label: an approved trusted check, of established origin, confirmed sufficient by a human, at the matching commit.',
  inferred: 'Label: evidence at the matching commit, short of observed.',
  stale: 'Label: the evidence ran on a different commit.',
  missing: 'Label: no evidence, or evidence a human judged insufficient.',

  // Flags (ADR 0005)
  'no-independent-human-approval': 'No approval standing at merge is from an actor established as human and as independent of the PR author and of every established prompter.',
  'only-ai-approval': 'Every approval standing at merge is from an actor established as AI.',
  'approved-revision-not-merged': 'An approval standing at merge is for a commit other than the revision merged.',
  'approved-while-obligations-unresolved': 'When an approval standing at merge was given, some obligation was short of resolved in at least one dimension.',
  raised: 'The flag applies, by the facts stated.',
  undetermined: 'The facts needed to decide the flag are unknown. Shown so it isn\'t lost.',

  // Timing against an approval (ADR 0003, Time) or the merge (ADR 0008)
  existed: 'Existed before the approval or the merge it is compared with, by the strict timing rule.',
  'timing-unknown': 'Whether it came before the approval or the merge can\'t be established. Never counted as available.',
  after: 'Came after the approval or the merge. Never counted for it.',

  // Source-time bases
  'platform-recorded': 'A timestamp from the platform where the event happened.',
  'pilotbook-recorded': 'Fieldstation\'s own clock. In shadow mode, the operator controls it.',
  'pilotbook-seen': 'When a collection run saw a claim, on Fieldstation\'s own clock: it existed no later than this, and may be older.',
  'producer-reported': 'A time supplied by whoever produced the item, such as a committer date.',

  // Independence
  independent: 'Not the PR author or any prompter a governed source establishes, each compared by account.',
  'not-independent': 'The PR author, or a prompter a governed source establishes.',

  // Who ran an operator command, as the operator declared it (ADR 0011, 2026-10-20 amendment)
  person: "The operator declared that a person decided the act and ran the command. The operator's statement: Fieldstation doesn't establish it.",
  agent: 'The operator declared that an AI agent or another program ran the command. A confirmation or an operator authorization declared so is recorded and doesn\'t count.',

  // Standing at merge (ADR 0005, ADR 0008)
  'not-before-merge': 'Not established as given before the merge, so it doesn\'t stand at merge.',
  dismissed: 'Withdrawn by a dismissal on the platform.',
  replaced: 'Replaced by a later approval or change request from the same reviewer.',

  // Review states, as the platform reports them
  approved: 'The reviewer approved the commit named.',
  'changes-requested': 'The reviewer requested changes.',
  commented: 'The reviewer commented without approving or requesting changes.',

  // Merge
  'fast-forward': 'The merged head itself became the branch head.',
  merge: 'A merge commit landed.',
  squash: 'A new commit with the PR\'s combined change landed.',
  rebase: 'Rewritten commits landed.',
  'same-commit': 'The commit that landed is the merged head.',
  'patch-equivalent-established': 'Fieldstation computed matching patch IDs for the merged head\'s change and the landed change.',
  'differs-established': 'The landed change differs from the merged head\'s change.',

  // Participants
  author: 'The PR author, as the platform records.',
  prompter: 'Who prompted the agent.',
  'co-author': "Named as co-author in a commit trailer: the committer's claim. It doesn't establish who the co-author is, or whether it's an AI.",

  // Evidence outcomes, as the platform or the uploader reports them.
  success: 'The check or artifact reports success. It proves only what it asserts.',
  failure: 'The check or artifact reports failure.',
  other: 'Neither success nor failure, such as cancelled, skipped, or neutral.',

  // Why a run couldn't read a source it needed (ADR 0009).
  forbidden: 'The platform refused the request: the token may lack access (HTTP 401 or 403).',
  'not-found': 'The platform answered that it has nothing at that address, or hides it from the token (HTTP 404).',
  'too-large': 'The platform refused to return the whole response, such as a diff over its size limit.',
  error: 'Any other failure: a server error, a rate limit, or no response at all.',
};
