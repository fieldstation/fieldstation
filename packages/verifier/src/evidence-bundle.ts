// Re-exports the pure `fieldstation-evidence/1` contract from `@fieldstationsh/core`
// so `@fieldstationsh/verifier` and `@fieldstationsh/github` share one canonical source
// of truth without `@fieldstationsh/github` ever importing `@fieldstationsh/verifier`.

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
} from "@fieldstationsh/core";
