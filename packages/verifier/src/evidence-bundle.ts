// Re-exports the pure `fieldstation-evidence/1` contract from `@fieldstation/core`
// so `@fieldstation/verifier` and `@fieldstation/github` share one canonical source
// of truth without `@fieldstation/github` ever importing `@fieldstation/verifier`.

export {
  BUILD_STATES,
  EVIDENCE_BUNDLE_SCHEMA,
  KNOWN_EXECUTOR_KINDS,
  bundleDigest,
  evidenceBundleToCollectedItem,
  gradeEvidenceBundle,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type BuildState,
  type BundleEvidenceBasis as EvidenceBasis,
  type BundleGrade,
  type BundleToEvidenceOptions,
  type ConfinementKind,
  type ExecutorKind,
  type Guarantees,
  type KnownExecutorKind,
  type ReviewDepth,
  type RiskTier,
  type VerificationEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "@fieldstation/core";
