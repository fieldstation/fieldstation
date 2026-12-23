import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import {
  EVIDENCE_BUNDLE_SCHEMA,
  SSH_EVIDENCE_NAMESPACE,
  SSH_JUDGMENT_NAMESPACE,
  buildEvidenceSignaturePayload,
  buildJudgmentSignaturePayload,
  canonicalSignaturePayload,
  sealEvidenceBundle,
} from '@fieldstationsh/core';

import {
  ALLOWED_SIGNERS_ENV_VAR,
  SIGNING_KEY_ENV_VAR,
  isVerifiedCiContext,
  readDetachedSignatureFile,
  resolveSshSigningKey,
  sha256Hex,
  signPayloadWithSsh,
  verifyDetachedSshSignature,
  writeDetachedSignatureFile,
} from '../src/index.ts';
import { CHANGE, HEAD_SHA, LANDED_SHA } from './fixtures.ts';

const dir = mkdtempSync(join(tmpdir(), 'fieldstation-ssh-sign-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));

function generateEphemeralKey(name: string): { readonly privateKey: string; readonly publicKey: string; readonly pubText: string } {
  const privateKey = join(dir, name);
  const publicKey = `${privateKey}.pub`;
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', `${name}@local-test`, '-f', privateKey], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return { privateKey, publicKey, pubText: readFileSync(publicKey, 'utf8').trim() };
}

describe('standard OpenSSH signing and boundary verification (ssh-signing.ts)', () => {
  test('signs and verifies judgment and evidence payloads end-to-end with real ssh-keygen and rejects tampering/wrong keys/PII principals', () => {
    const reviewerKey = generateEphemeralKey('reviewer');
    const unauthorizedKey = generateEphemeralKey('unauthorized');

    const allowedSigners = join(dir, 'allowed_signers');
    writeFileSync(allowedSigners, `reviewer-bob ${reviewerKey.pubText}\n`, 'utf8');

    const judgmentPayload = buildJudgmentSignaturePayload(
      {
        kind: 'sufficiency',
        change: CHANGE,
        headSha: HEAD_SHA,
        itemId: 'su-001122334455',
        obligationId: 'ob-1',
        actorId: 'act-000000000002',
        runBy: 'person',
        value: 'human-confirmed-in-scope',
        coversWholeCriterion: true,
        scope: 'Verified checkout flow in staging',
        reason: 'All edge cases pass',
        evidenceIds: ['cr-1'],
        bundleSha256: null,
        signedAt: '2026-12-18T10:00:00Z',
      },
      sha256Hex,
    );

    const detached = signPayloadWithSsh(judgmentPayload, { signingKey: reviewerKey.privateKey });
    assert.equal(detached.namespace, SSH_JUDGMENT_NAMESPACE);
    assert.match(detached.key_fingerprint, /^SHA256:[A-Za-z0-9+/]{43}$/);
    assert.equal(JSON.stringify(detached).includes('reviewer@local-test'), false, 'must never persist key comment/email PII');

    const sigPath = join(dir, 'attestations', 'su-001122334455.sig.json');
    writeDetachedSignatureFile(sigPath, detached);
    const reread = readDetachedSignatureFile(sigPath);
    assert.deepEqual(reread, detached);

    // Valid CI verification against governed allowed_signers
    const verifiedCi = verifyDetachedSshSignature(reread, {
      expectedNamespace: SSH_JUDGMENT_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'ci',
    });
    assert.equal(verifiedCi.status, 'verified');
    assert.equal(verifiedCi.verifiedBy, 'ci');
    assert.equal(verifiedCi.principal, 'reviewer-bob');
    assert.equal(verifiedCi.keyFingerprint, detached.key_fingerprint);
    assert.equal(verifiedCi.headSha, HEAD_SHA);

    // Wrong namespace fails closed -> invalid
    const wrongNs = verifyDetachedSshSignature(reread, {
      expectedNamespace: SSH_EVIDENCE_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'ci',
    });
    assert.equal(wrongNs.status, 'invalid');
    assert.equal(wrongNs.principal, null);

    // Wrong head SHA fails closed -> invalid
    const wrongHead = verifyDetachedSshSignature(reread, {
      expectedNamespace: SSH_JUDGMENT_NAMESPACE,
      expectedHeadSha: LANDED_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'ci',
    });
    assert.equal(wrongHead.status, 'invalid');

    // Tampered payload (even with recomputed payload_sha256) fails SSH cryptographic verify -> invalid
    const tamperedPayload = { ...judgmentPayload, item_id: 'su-tampered0000' };
    const tamperedSig = {
      ...reread,
      payload: tamperedPayload,
      payload_sha256: sha256Hex(canonicalSignaturePayload(tamperedPayload)),
    };
    const tamperedVerify = verifyDetachedSshSignature(tamperedSig, {
      expectedNamespace: SSH_JUDGMENT_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'ci',
    });
    assert.equal(tamperedVerify.status, 'invalid');

    // Unauthorized key not in allowed_signers -> invalid
    const unauthSig = signPayloadWithSsh(judgmentPayload, { signingKey: unauthorizedKey.privateKey });
    const unauthVerify = verifyDetachedSshSignature(unauthSig, {
      expectedNamespace: SSH_JUDGMENT_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'ci',
    });
    assert.equal(unauthVerify.status, 'invalid');
    assert.equal(unauthVerify.principal, null);

    // allowed_signers using raw email as principal is rejected from ledger metadata (Hard Invariant #5)
    const piiSigners = join(dir, 'pii_signers');
    writeFileSync(piiSigners, `bob@example.com ${reviewerKey.pubText}\n`, 'utf8');
    const piiVerify = verifyDetachedSshSignature(reread, {
      expectedNamespace: SSH_JUDGMENT_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: piiSigners,
      verifiedBy: 'ci',
    });
    assert.equal(piiVerify.status, 'invalid');
    assert.equal(piiVerify.principal, null);

    // allowed_signers accidentally containing a private key fails closed
    const secretSigners = join(dir, 'secret_signers');
    writeFileSync(secretSigners, readFileSync(reviewerKey.privateKey, 'utf8'), 'utf8');
    assert.throws(
      () =>
        verifyDetachedSshSignature(reread, {
          expectedNamespace: SSH_JUDGMENT_NAMESPACE,
          expectedHeadSha: HEAD_SHA,
          allowedSignersPath: secretSigners,
          verifiedBy: 'ci',
        }),
      /secret or private key/,
    );

    // Evidence bundle signing & verification round-trip
    const bundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: '2026-12-18T10:00:00Z',
        change: {
          host: 'github.com',
          repo: 'acme/shop',
          pr: 12,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          build_state: 'known',
          pr_head_served: true,
        },
        run: {
          id: 'verify-ssh-1',
          kind: 'review',
          follows: null,
          started_at: '2026-12-18T09:55:00Z',
          ended_at: '2026-12-18T09:59:00Z',
          end: 'completed',
          change_verified: true,
        },
        execution: {
          executor_kind: 'claude-code',
          model: 'claude-sonnet-4-6',
          confinement: 'container',
          guarantees: {
            confined: true,
            fenced: true,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 0,
            own_agent: false,
          },
          initiated_by: { actor_id: 'act-reviewer', github_login_hash: null, is_pr_author: false },
        },
        risk_and_scope: { depth: 'standard', tier: 'standard', matched_areas: [], skipped_reason: null },
        checks: [
          {
            id: 'chk-1',
            text_hash: sha256Hex('Works'),
            source: 'ticket',
            outcome: 'passed',
            basis: 'seen',
            evidence_hashes: [sha256Hex('img')],
          },
        ],
        limits: [],
        findings: [],
        human_post: null,
      },
      sha256Hex,
      true,
    );
    const evPayload = buildEvidenceSignaturePayload(bundle, 'act-reviewer', '2026-12-18T10:05:00Z');
    const evSig = signPayloadWithSsh(evPayload, { signingKey: reviewerKey.privateKey });
    const evVerified = verifyDetachedSshSignature(evSig, {
      expectedNamespace: SSH_EVIDENCE_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'local',
    });
    assert.equal(evVerified.status, 'verified');
    assert.equal(evVerified.verifiedBy, 'local');
    assert.equal(evVerified.principal, 'reviewer-bob');
  });

  test('resolves signing keys with explicit > env > git user.signingkey precedence and supports literal key:: pubkeys', () => {
    assert.equal(
      resolveSshSigningKey({
        signingKey: '/explicit/key.pub',
        env: { [SIGNING_KEY_ENV_VAR]: '/env/key.pub' },
        readGitConfig: () => '/git/key.pub',
      }),
      '/explicit/key.pub',
    );
    assert.equal(
      resolveSshSigningKey({
        env: { [SIGNING_KEY_ENV_VAR]: '/env/key.pub' },
        readGitConfig: () => '/git/key.pub',
      }),
      '/env/key.pub',
    );
    assert.equal(
      resolveSshSigningKey({
        env: {},
        readGitConfig: (k) => (k === 'gpg.format' ? 'ssh' : 'key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'),
      }),
      'key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample',
    );
    // Non-SSH GPG key ID in git user.signingkey is ignored when gpg.format != ssh
    assert.throws(
      () =>
        resolveSshSigningKey({
          env: {},
          readGitConfig: (k) => (k === 'gpg.format' ? 'openpgp' : 'ABCDEF1234567890'),
        }),
      /No SSH signing key configured/,
    );

    // Verified CI context helper requires GITHUB_ACTIONS=true, GITHUB_RUN_ID, matching repo, and matching host
    assert.equal(
      isVerifiedCiContext(CHANGE, {
        GITHUB_ACTIONS: 'true',
        GITHUB_RUN_ID: '12345',
        GITHUB_REPOSITORY: 'acme/shop',
      }),
      true,
    );
    assert.equal(
      isVerifiedCiContext(CHANGE, {
        GITHUB_ACTIONS: 'true',
        GITHUB_RUN_ID: '12345',
        GITHUB_REPOSITORY: 'acme/shop',
        GITHUB_SERVER_URL: 'https://github.enterprise.internal',
      }),
      false,
    );
    assert.equal(
      isVerifiedCiContext(CHANGE, {
        GITHUB_ACTIONS: 'true',
        GITHUB_RUN_ID: '12345',
        GITHUB_REPOSITORY: 'other/repo',
      }),
      false,
    );
    assert.equal(ALLOWED_SIGNERS_ENV_VAR, 'FIELDSTATION_ALLOWED_SIGNERS');
  });

  test('fails closed on missing verify fingerprint, malformed detached signature fields, and unexpected keys', () => {
    const reviewerKey = generateEphemeralKey('hardening');
    const allowedSigners = join(dir, 'hardening_allowed_signers');
    writeFileSync(allowedSigners, `sec-ops ${reviewerKey.pubText}\n`, 'utf8');

    const payload = buildJudgmentSignaturePayload(
      {
        kind: 'risk-accepted',
        change: CHANGE,
        headSha: HEAD_SHA,
        itemId: 'ra-001122334455',
        obligationId: 'ob-1',
        actorId: 'act-000000000002',
        runBy: 'person',
        value: null,
        coversWholeCriterion: null,
        scope: 'Scope',
        reason: 'Reason',
        evidenceIds: [],
        bundleSha256: null,
        signedAt: '2026-12-18T10:00:00Z',
      },
      sha256Hex,
    );
    const sig = signPayloadWithSsh(payload, { signingKey: reviewerKey.privateKey });

    // Custom ssh-keygen output omitting SHA256 fingerprint must fail closed (never trust attacker key_fingerprint)
    const noFpVerify = verifyDetachedSshSignature(sig, {
      expectedNamespace: SSH_JUDGMENT_NAMESPACE,
      expectedHeadSha: HEAD_SHA,
      allowedSignersPath: allowedSigners,
      verifiedBy: 'ci',
      runSshKeygen: (args) => {
        if (args[1] === 'find-principals') return { status: 0, stdout: 'sec-ops\n', stderr: '' };
        if (args[1] === 'verify') return { status: 0, stdout: 'Good signature for sec-ops\n', stderr: '' };
        return { status: 1, stdout: '', stderr: '' };
      },
    });
    assert.equal(noFpVerify.status, 'invalid');
    assert.equal(noFpVerify.principal, null);

    // Extra envelope field is rejected by readDetachedSignatureFile
    const extraPath = join(dir, 'extra-field.sig.json');
    writeFileSync(extraPath, `${JSON.stringify({ ...sig, extra: true })}\n`, 'utf8');
    assert.throws(() => readDetachedSignatureFile(extraPath), /unexpected or missing fields/);

    // Missing `payload.change` on evidence signature is rejected cleanly
    const missingChangePath = join(dir, 'missing-change.sig.json');
    writeFileSync(
      missingChangePath,
      `${JSON.stringify({
        ...sig,
        namespace: SSH_EVIDENCE_NAMESPACE,
        payload: {
          schema: SSH_EVIDENCE_NAMESPACE,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          run_id: 'r1',
          bundle_sha256: 'a'.repeat(64),
          signed_by_actor: 'act-1',
          signed_at: '2026-12-18T10:00:00Z',
        },
      })}\n`,
      'utf8',
    );
    assert.throws(() => readDetachedSignatureFile(missingChangePath), /malformed fieldstation-evidence\/1 payload/);
  });
});
