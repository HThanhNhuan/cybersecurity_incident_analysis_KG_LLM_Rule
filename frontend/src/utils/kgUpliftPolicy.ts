/**
 * Scientific KG Uplift Policy & Multi-Tier Evidence Eligibility Engine (APP-4.4E / E3-B6).
 *
 * Enforces zero-fabrication research standards for Knowledge Graph uplift claims:
 * 1. Decouples 5 independent evidence eligibility tiers (Holdout, Context, Spec, AST, Telemetry).
 * 2. Preserves valid upstream evidence when downstream evaluation fails.
 * 3. Suppresses unsupported KG uplift claims and telemetry delta claims for failed, missing,
 *    incomplete, unevaluated, or contradictory evidence.
 * 4. Strictly prohibits claims of general KG superiority, statistical significance, or universal superiority.
 * 5. Preserves canonical scientific verdicts and failure dispositions.
 */

import type {
  PairedExperimentResult,
} from '@/types/research';

export interface PairIntegrityResult {
  valid: boolean;
  reasons: string[];
}

export interface TierEligibility {
  tier: number;
  name: string;
  eligible: boolean;
  reason?: string;
  displayDeltas?: boolean;
}

export interface HoldoutEligibility extends TierEligibility {
  flatMeanP10?: number | null;
  kgMeanP10?: number | null;
  deltaMeanP10?: number | null;
  flatMeanR10?: number | null;
  kgMeanR10?: number | null;
  deltaMeanR10?: number | null;
  verdict?: string;
}

export interface ContextDiffEligibility extends TierEligibility {
  sharedCount: number;
  kgOnlyCount: number;
  flatOnlyCount: number;
}

export interface SpecDiffEligibility extends TierEligibility {
  flatStatus?: string;
  kgStatus?: string;
}

export interface SigmaAstEligibility extends TierEligibility {
  flatCompiled: boolean;
  kgCompiled: boolean;
}

export interface TelemetryEligibility extends TierEligibility {
  status: string;
  labelledAvailable: boolean;
  displayDeltas: boolean;
}

export interface DetectionAlteredState {
  label: string;
  cssClass: string;
  altered: boolean | null;
  status: 'DIVERGED' | 'IDENTICAL' | 'ONE_ARM_FAILED' | 'BOTH_ARMS_FAILED' | 'NOT_COMPILED' | 'UNAVAILABLE';
}

/**
 * Canonical scientific verdicts across all 7 evaluation dimensions and overall suite.
 */
export const CANONICAL_SCIENTIFIC_VERDICTS = [
  'SAME_CONTEXT_SAME_RULE',
  'DIFFERENT_CONTEXT_SAME_RULE',
  'DIFFERENT_DETECTION_LOGIC',
  'ONE_ARM_FAILED',
  'BOTH_ARMS_FAILED',
  'NOT_EVALUATED',
  'INSUFFICIENT_EVIDENCE',
  'NO_OBSERVED_DIFFERENCE',
  'MEASURABLE_REGRESSION',
  'MIXED_BY_METRIC',
] as const;

export type CanonicalScientificVerdict = (typeof CANONICAL_SCIENTIFIC_VERDICTS)[number];

/**
 * Prohibited copy regex patterns representing unsupported inferential claims.
 * Prohibits:
 * - "statistically significant improvement" or "statistically significant regression" (N=10 descriptive holdout)
 * - "KG superior" or "KG-Assisted is superior"
 * - "proven detection uplift"
 * - "universal superiority"
 * - "100% accurate"
 */
export const PROHIBITED_COPY_PATTERNS: readonly RegExp[] = [
  /statistically significant/i,
  /kg\s*(?:is\s*)?superior/i,
  /proven detection uplift/i,
  /universal superiority/i,
  /100%\s*accurate/i,
];

/**
 * Validates scientific pairing contract and historical archive integrity.
 *
 * Rules:
 * - Both arm run identifiers (flat_run_id, kg_run_id) must be present and non-empty.
 * - Evaluation cohort must be defined.
 * - Corpus and KG snapshot fingerprints must be present.
 * - Historical archive presence (e.g. flat_arm_archive, kg_arm_archive, isolated DB snapshot)
 *   satisfies persistence validity even if live DB records are absent (flat_run_live_in_db: false).
 * - Detects contradictory execution states (e.g. classified as completed but marked failed).
 */
export function validatePairIntegrity(
  pair: Partial<PairedExperimentResult> | null | undefined
): PairIntegrityResult {
  if (!pair) {
    return { valid: false, reasons: ['Missing paired experiment record'] };
  }

  const reasons: string[] = [];

  if (!pair.pair_id || typeof pair.pair_id !== 'string' || !pair.pair_id.trim()) {
    reasons.push('Missing or empty pair identifier (pair_id)');
  }

  if (!pair.flat_run_id || typeof pair.flat_run_id !== 'string' || !pair.flat_run_id.trim()) {
    reasons.push('Missing or empty Flat Arm run identifier (flat_run_id)');
  }

  if (!pair.kg_run_id || typeof pair.kg_run_id !== 'string' || !pair.kg_run_id.trim()) {
    reasons.push('Missing or empty KG Arm run identifier (kg_run_id)');
  }

  if (!pair.cohort || typeof pair.cohort !== 'string' || !pair.cohort.trim()) {
    reasons.push('Missing or empty evaluation cohort');
  }

  if (!pair.ticket_id || typeof pair.ticket_id !== 'string' || !pair.ticket_id.trim()) {
    reasons.push('Missing or empty ticket identifier (ticket_id)');
  }

  const SHA256_REGEX = /^[a-f0-9]{64}$/i;
  if (!pair.corpus_fingerprint || typeof pair.corpus_fingerprint !== 'string' || !SHA256_REGEX.test(pair.corpus_fingerprint.trim())) {
    reasons.push('Missing or malformed corpus fingerprint (expected 64-char hex SHA-256)');
  }

  if (!pair.kg_snapshot_fingerprint || typeof pair.kg_snapshot_fingerprint !== 'string' || !SHA256_REGEX.test(pair.kg_snapshot_fingerprint.trim())) {
    reasons.push('Missing or malformed KG snapshot fingerprint (expected 64-char hex SHA-256)');
  }

  if (pair.ticket_fingerprint !== undefined && (typeof pair.ticket_fingerprint !== 'string' || !SHA256_REGEX.test(pair.ticket_fingerprint.trim()))) {
    reasons.push('Malformed ticket fingerprint (expected 64-char hex SHA-256)');
  }

  // Cross-validate arm archives if present
  if (pair.flat_arm_archive) {
    if (pair.flat_arm_archive.run_id && pair.flat_run_id && pair.flat_arm_archive.run_id !== pair.flat_run_id) {
      reasons.push('Flat arm archive run_id does not match flat_run_id');
    }
    if (pair.flat_arm_archive.ticket_id && pair.ticket_id && pair.flat_arm_archive.ticket_id !== pair.ticket_id) {
      reasons.push('Flat arm archive ticket_id does not match pair ticket_id');
    }
  }

  if (pair.kg_arm_archive) {
    if (pair.kg_arm_archive.run_id && pair.kg_run_id && pair.kg_arm_archive.run_id !== pair.kg_run_id) {
      reasons.push('KG arm archive run_id does not match kg_run_id');
    }
    if (pair.kg_arm_archive.ticket_id && pair.ticket_id && pair.kg_arm_archive.ticket_id !== pair.ticket_id) {
      reasons.push('KG arm archive ticket_id does not match pair ticket_id');
    }
  }

  if (pair.flat_arm_archive?.ticket_id && pair.kg_arm_archive?.ticket_id) {
    if (pair.flat_arm_archive.ticket_id !== pair.kg_arm_archive.ticket_id) {
      reasons.push('Flat and KG arm archives have conflicting ticket identifiers');
    }
  }

  // Contradictory execution state checks
  const classification = pair.pair_classification;
  const flatStatus = pair.metrics?.flat?.generation_completed_status;
  const kgStatus = pair.metrics?.kg?.generation_completed_status;

  if (classification === 'BOTH_ARMS_FAILED') {
    if (flatStatus === 'COMPLETED' && kgStatus === 'COMPLETED') {
      reasons.push('Contradictory execution status: pair classified as BOTH_ARMS_FAILED but both arms completed');
    }
  } else if (classification === 'ONE_ARM_FAILED') {
    if (flatStatus === 'COMPLETED' && kgStatus === 'COMPLETED') {
      reasons.push('Contradictory execution status: pair classified as ONE_ARM_FAILED but both arms completed');
    }
    if (flatStatus === 'FAILED' && kgStatus === 'FAILED') {
      reasons.push('Contradictory execution status: pair classified as ONE_ARM_FAILED but both arms failed');
    }
  } else if (classification === 'SAME_CONTEXT_SAME_RULE' || classification === 'DIFFERENT_CONTEXT_SAME_RULE') {
    if (flatStatus === 'FAILED' || kgStatus === 'FAILED') {
      reasons.push(`Contradictory execution status: pair classified as ${classification} but an arm failed`);
    }
  }

  return {
    valid: reasons.length === 0,
    reasons,
  };
}

/**
 * Tier 1: Grounded Retrieval Holdout Eligibility.
 *
 * Source: Reused frozen KG-EVAL-1.1 benchmark (N=10 queries).
 * Decoupled from downstream fresh generation run failures.
 */
export function getHoldoutEligibility(
  summary: Record<string, any> | null | undefined
): HoldoutEligibility {
  if (!summary) {
    return {
      tier: 1,
      name: 'Grounded Retrieval Holdout',
      eligible: false,
      reason: 'Holdout summary evidence not available',
    };
  }

  const provType = summary.provenance_type;
  if (!provType || typeof provType !== 'string' || !provType.trim()) {
    return {
      tier: 1,
      name: 'Grounded Retrieval Holdout',
      eligible: false,
      reason: 'Holdout provenance type missing or unverified',
    };
  }

  if (summary.status !== 'EVALUATED') {
    return {
      tier: 1,
      name: 'Grounded Retrieval Holdout',
      eligible: false,
      reason: `Holdout benchmark status is ${summary.status || 'UNSPECIFIED'}`,
    };
  }

  const totalQueries = summary.total_queries;
  if (typeof totalQueries !== 'number' || totalQueries <= 0) {
    return {
      tier: 1,
      name: 'Grounded Retrieval Holdout',
      eligible: false,
      reason: 'No evaluated holdout queries recorded',
    };
  }

  const pFlat = summary.flat_mean_precision_at_10;
  const pKg = summary.kg_mean_precision_at_10;
  const deltaP = summary.delta_mean_precision_at_10;
  const rFlat = summary.flat_mean_recall_at_10;
  const rKg = summary.kg_mean_recall_at_10;
  const deltaR = summary.delta_mean_recall_at_10;

  const validNumbers = [pFlat, pKg, deltaP, rFlat, rKg, deltaR].every(
    (n) => typeof n === 'number' && Number.isFinite(n)
  );

  if (!validNumbers) {
    return {
      tier: 1,
      name: 'Grounded Retrieval Holdout',
      eligible: false,
      reason: 'Incomplete or non-finite precision/recall metrics in holdout summary',
    };
  }

  // Derive scientific verdict from precision/recall deltas and query outcomes
  let calculatedVerdict: string;
  if (
    deltaP < 0 ||
    deltaR < 0 ||
    (typeof summary.degraded_queries === 'number' && summary.degraded_queries > 0 && (summary.improved_queries ?? 0) === 0)
  ) {
    calculatedVerdict = 'MEASURABLE_REGRESSION';
  } else if (
    deltaP === 0 &&
    deltaR === 0 &&
    (summary.degraded_queries ?? 0) === 0 &&
    (summary.improved_queries ?? 0) === 0
  ) {
    calculatedVerdict = 'NO_OBSERVED_DIFFERENCE';
  } else if (
    deltaP > 0 ||
    deltaR > 0 ||
    (typeof summary.improved_queries === 'number' && summary.improved_queries > (summary.degraded_queries ?? 0))
  ) {
    calculatedVerdict = 'MEASURABLE_IMPROVEMENT';
  } else {
    calculatedVerdict = 'NO_OBSERVED_DIFFERENCE';
  }

  // Validate consistency against recorded scientific verdict if specified
  const recordedVerdict = summary.verdict || summary.scientific_verdict;
  if (recordedVerdict && typeof recordedVerdict === 'string' && recordedVerdict.trim()) {
    if (recordedVerdict.trim() !== calculatedVerdict) {
      return {
        tier: 1,
        name: 'Grounded Retrieval Holdout',
        eligible: false,
        reason: `Holdout metrics inconsistent with scientific verdict: metrics indicate ${calculatedVerdict} but record claims ${recordedVerdict.trim()}`,
      };
    }
  }

  return {
    tier: 1,
    name: 'Grounded Retrieval Holdout',
    eligible: true,
    flatMeanP10: pFlat,
    kgMeanP10: pKg,
    deltaMeanP10: deltaP,
    flatMeanR10: rFlat,
    kgMeanR10: rKg,
    deltaMeanR10: deltaR,
    verdict: calculatedVerdict,
  };
}

/**
 * Tier 2: Context / Graph Differences Eligibility.
 *
 * Source: Stage 7 context allocation and evidence selection.
 * Independent of downstream compilation or telemetry failure.
 */
export function getContextDiffEligibility(
  pair: Partial<PairedExperimentResult> | null | undefined
): ContextDiffEligibility {
  const integrity = validatePairIntegrity(pair);
  if (!integrity.valid) {
    return {
      tier: 2,
      name: 'Context Differences',
      eligible: false,
      reason: `Invalid pair integrity: ${integrity.reasons.join('; ')}`,
      sharedCount: 0,
      kgOnlyCount: 0,
      flatOnlyCount: 0,
    };
  }

  const ctxDiff = pair?.context_difference;
  if (!ctxDiff || !Array.isArray(ctxDiff.shared_context_eids)) {
    return {
      tier: 2,
      name: 'Context Differences',
      eligible: false,
      reason: 'Context difference evidence not recorded for this pair',
      sharedCount: 0,
      kgOnlyCount: 0,
      flatOnlyCount: 0,
    };
  }

  const sharedCount = ctxDiff.shared_context_eids.length;
  const kgOnlyCount = Array.isArray(ctxDiff.kg_only_context_eids) ? ctxDiff.kg_only_context_eids.length : 0;
  const flatOnlyCount = Array.isArray(ctxDiff.flat_only_context_eids) ? ctxDiff.flat_only_context_eids.length : 0;

  return {
    tier: 2,
    name: 'Context Differences',
    eligible: true,
    sharedCount,
    kgOnlyCount,
    flatOnlyCount,
  };
}

/**
 * Tier 3: Detection Specification Differences Eligibility.
 *
 * Source: Stage 8 specification draft & Stage 9 verification.
 * Independent of downstream Sigma AST compilation or telemetry execution.
 */
export function getSpecDiffEligibility(
  pair: Partial<PairedExperimentResult> | null | undefined
): SpecDiffEligibility {
  const integrity = validatePairIntegrity(pair);
  if (!integrity.valid) {
    return {
      tier: 3,
      name: 'Specification Differences',
      eligible: false,
      reason: `Invalid pair integrity: ${integrity.reasons.join('; ')}`,
    };
  }

  const flatStatus = pair?.metrics?.flat?.spec_verification_status;
  const kgStatus = pair?.metrics?.kg?.spec_verification_status;

  if (!flatStatus || !kgStatus) {
    return {
      tier: 3,
      name: 'Specification Differences',
      eligible: false,
      reason: 'Specification verification status missing for one or both arms',
    };
  }

  return {
    tier: 3,
    name: 'Specification Differences',
    eligible: true,
    flatStatus,
    kgStatus,
  };
}

/**
 * Tier 4: Sigma Rule AST Logic Comparison Eligibility.
 *
 * Evaluates whether normalized Sigma AST logic can be compared.
 * Requires successful rule compilation by both arms.
 * Suppresses comparison if either arm failed compilation.
 */
export function getSigmaAstEligibility(
  pair: Partial<PairedExperimentResult> | null | undefined
): SigmaAstEligibility {
  const integrity = validatePairIntegrity(pair);
  if (!integrity.valid) {
    return {
      tier: 4,
      name: 'Sigma AST Logic',
      eligible: false,
      flatCompiled: false,
      kgCompiled: false,
      reason: `Invalid pair integrity: ${integrity.reasons.join('; ')}`,
    };
  }

  const flatStatus = pair?.metrics?.flat?.generation_completed_status;
  const kgStatus = pair?.metrics?.kg?.generation_completed_status;
  const classification = pair?.pair_classification;

  const flatFp = pair?.sigma_logic_comparison?.flat_detection_fingerprint;
  const kgFp = pair?.sigma_logic_comparison?.kg_detection_fingerprint;

  const flatYaml = pair?.flat_arm_archive?.stage10_sigma_rule?.sigma_yaml;
  const kgYaml = pair?.kg_arm_archive?.stage10_sigma_rule?.sigma_yaml;

  const flatCompiled = flatStatus === 'COMPLETED' && (Boolean(flatFp) || Boolean(flatYaml));
  const kgCompiled = kgStatus === 'COMPLETED' && (Boolean(kgFp) || Boolean(kgYaml));

  if (classification === 'BOTH_ARMS_FAILED' || (!flatCompiled && !kgCompiled)) {
    return {
      tier: 4,
      name: 'Sigma AST Logic',
      eligible: false,
      flatCompiled: false,
      kgCompiled: false,
      reason: 'Rule comparison unavailable: both arms failed execution',
    };
  }

  if (classification === 'ONE_ARM_FAILED' || !flatCompiled || !kgCompiled) {
    const failedArm = !flatCompiled ? 'Flat Arm' : 'KG Arm';
    return {
      tier: 4,
      name: 'Sigma AST Logic',
      eligible: false,
      flatCompiled,
      kgCompiled,
      reason: `Rule comparison unavailable: ${failedArm} failed compilation`,
    };
  }

  return {
    tier: 4,
    name: 'Sigma AST Logic',
    eligible: true,
    flatCompiled: true,
    kgCompiled: true,
  };
}

/**
 * Tier 5: Telemetry Detection Effectiveness Eligibility.
 *
 * Evaluates whether telemetry delta metrics (Δ Precision, Δ Recall, Δ F1, Δ FPR) can be displayed.
 *
 * Strict suppression criteria:
 * 1. Both arms must have compiled valid rules (Tier 4 eligible).
 * 2. Pair classification must NOT be ONE_ARM_FAILED or BOTH_ARMS_FAILED.
 * 3. Telemetry status must be EVALUATED_CONTROLLED_FIXTURE with labelled ground truth.
 * 4. If status is DETECTION_EFFECTIVENESS_NOT_EVALUATED, deltas are strictly suppressed.
 * 5. All delta values must be finite numbers (no NaN, null, Infinity).
 */
export function getTelemetryEligibility(
  pair: Partial<PairedExperimentResult> | null | undefined
): TelemetryEligibility {
  const integrity = validatePairIntegrity(pair);
  if (!integrity.valid) {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: 'NOT_EVALUATED',
      labelledAvailable: false,
      reason: `Invalid pair integrity: ${integrity.reasons.join('; ')}`,
    };
  }

  const classification = pair?.pair_classification;
  if (classification === 'BOTH_ARMS_FAILED' || classification === 'ONE_ARM_FAILED') {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: pair?.telemetry_evaluation?.status || 'EVALUATION_UNAVAILABLE',
      labelledAvailable: false,
      reason: 'Evaluation unavailable: arm failed execution',
    };
  }

  const astElig = getSigmaAstEligibility(pair);
  if (!astElig.eligible) {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: pair?.telemetry_evaluation?.status || 'EVALUATION_UNAVAILABLE',
      labelledAvailable: false,
      reason: astElig.reason || 'Evaluation unavailable: rule compilation failed',
    };
  }

  const tel = pair?.telemetry_evaluation;
  if (!tel || tel.status === 'DETECTION_EFFECTIVENESS_NOT_EVALUATED' || !tel.status) {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: tel?.status || 'DETECTION_EFFECTIVENESS_NOT_EVALUATED',
      labelledAvailable: Boolean(tel?.labelled_ground_truth_available),
      reason: 'Detection effectiveness not evaluated on labelled events',
    };
  }

  // Exact authorized evaluated status check
  const AUTHORIZED_TELEMETRY_EVALUATED_STATUS = 'EVALUATED_CONTROLLED_FIXTURE';
  if (tel.status !== AUTHORIZED_TELEMETRY_EVALUATED_STATUS) {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: tel.status,
      labelledAvailable: Boolean(tel.labelled_ground_truth_available),
      reason: `Evaluation status '${tel.status}' is not an authorized evaluated telemetry state`,
    };
  }

  if (!tel.labelled_ground_truth_available) {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: tel.status,
      labelledAvailable: false,
      reason: 'Labelled ground truth not available for empirical evaluation',
    };
  }

  // Validate finite delta values
  const deltas = [tel.precision_delta, tel.recall_delta, tel.f1_delta, tel.fpr_delta];
  const allFinite = deltas.every((d) => typeof d === 'number' && Number.isFinite(d));

  if (!allFinite) {
    return {
      tier: 5,
      name: 'Telemetry Detection Effectiveness',
      eligible: false,
      displayDeltas: false,
      status: tel.status,
      labelledAvailable: true,
      reason: 'Evaluation unavailable: incomplete or invalid metric values',
    };
  }

  return {
    tier: 5,
    name: 'Telemetry Detection Effectiveness',
    eligible: true,
    displayDeltas: true,
    status: tel.status,
    labelledAvailable: true,
  };
}

/**
 * Determines whether positive KG uplift can be claimed for a given pair or overall.
 *
 * Scientific Basis (RQ3 Findings):
 * - Grounded retrieval: MEASURABLE_REGRESSION (Mean P@10: -0.02, Mean R@10: -0.0167 on N=10 holdout).
 * - Context differences: 9/10 identical, 1/10 displaced without downstream improvement.
 * - Specifications: 10/10 identical verification status, 0 citations of KG-only evidence.
 * - Sigma AST: 0/7 compiled pairs altered normalized logic (100% identical).
 * - Telemetry: 8/10 unevaluated, 2/10 procedure-derived fixtures showed identical 0.0 delta.
 *
 * Therefore, under the zero-fabrication standard, positive KG uplift CANNOT be claimed.
 * Strictly returns false.
 */
export function canClaimPositiveUplift(
  _pair?: Partial<PairedExperimentResult> | null
): boolean {
  return false;
}

/**
 * Formats a telemetry delta metric, safely suppressing when ineligible or invalid.
 */
export function formatTelemetryDelta(
  val: number | null | undefined,
  isEligible: boolean
): string {
  if (!isEligible || val === null || val === undefined || !Number.isFinite(val)) {
    return 'NOT_EVALUATED (null)';
  }
  if (val === 0) {
    return '0.0';
  }
  if (val > 0) {
    return `+${val}`;
  }
  return `${val}`;
}

/**
 * Scans a given text or DOM string for prohibited inferential claims.
 * Returns an array of matched prohibited phrases (empty if compliant).
 */
export function scanProhibitedCopy(text: string): string[] {
  if (!text) return [];
  const matches: string[] = [];
  for (const pattern of PROHIBITED_COPY_PATTERNS) {
    const m = text.match(pattern);
    if (m) {
      matches.push(m[0]);
    }
  }
  return matches;
}

/**
 * Evaluates whether detection logic was altered between arms (B6-F04).
 *
 * Strictly distinguishes:
 * - YES (Diverged): Both arms compiled valid rules and normalized AST logic diverged.
 * - NO (Identical Logic): Both arms compiled valid rules and normalized AST logic is demonstrably identical.
 * - UNAVAILABLE (One Arm Failed): One arm failed compilation/execution.
 * - UNAVAILABLE (Both Arms Failed): Both arms failed compilation/execution.
 * - UNAVAILABLE (Not Compiled): Ineligible or missing compilation evidence.
 */
export function getDetectionAlteredState(
  pair: Partial<PairedExperimentResult> | null | undefined
): DetectionAlteredState {
  if (!pair) {
    return {
      label: 'UNAVAILABLE (Missing Record)',
      cssClass: 'text-dim',
      altered: null,
      status: 'UNAVAILABLE',
    };
  }

  const classification = pair.pair_classification;
  if (classification === 'BOTH_ARMS_FAILED') {
    return {
      label: 'UNAVAILABLE (Both Arms Failed)',
      cssClass: 'text-rose',
      altered: null,
      status: 'BOTH_ARMS_FAILED',
    };
  }

  if (classification === 'ONE_ARM_FAILED') {
    return {
      label: 'UNAVAILABLE (One Arm Failed)',
      cssClass: 'text-amber',
      altered: null,
      status: 'ONE_ARM_FAILED',
    };
  }

  const astElig = getSigmaAstEligibility(pair);
  if (!astElig.eligible || !astElig.flatCompiled || !astElig.kgCompiled) {
    return {
      label: 'UNAVAILABLE (Not Compiled)',
      cssClass: 'text-dim',
      altered: null,
      status: 'NOT_COMPILED',
    };
  }

  const alteredFlag = pair.trace_hierarchy?.level_7_kg_influenced_rule_predicate;
  const logicEq = pair.sigma_logic_comparison?.logic_equivalence;
  const flatFp = pair.sigma_logic_comparison?.flat_detection_fingerprint;
  const kgFp = pair.sigma_logic_comparison?.kg_detection_fingerprint;

  // Validate fingerprint format (64-char hex)
  const hex64Regex = /^[a-f0-9]{64}$/;
  const validFlatFp = typeof flatFp === 'string' && hex64Regex.test(flatFp);
  const validKgFp = typeof kgFp === 'string' && hex64Regex.test(kgFp);

  if (!validFlatFp || !validKgFp) {
    return {
      label: 'UNAVAILABLE (Invalid Detection Fingerprints)',
      cssClass: 'text-amber',
      altered: null,
      status: 'UNAVAILABLE',
    };
  }

  // Cross-validate logic equivalence, fingerprint equality, and predicate influence trace
  const fingerprintsIdentical = flatFp === kgFp;

  // Check for contradictions:
  // 1. Conflicting detection fingerprints vs normalized logic equivalence
  if (fingerprintsIdentical && logicEq !== 'IDENTICAL_EXECUTABLE_LOGIC') {
    return {
      label: 'UNAVAILABLE (Contradictory Logic Evidence: Identical Fingerprints but Non-Identical Equivalence)',
      cssClass: 'text-amber',
      altered: null,
      status: 'UNAVAILABLE',
    };
  }

  if (!fingerprintsIdentical && logicEq === 'IDENTICAL_EXECUTABLE_LOGIC') {
    return {
      label: 'UNAVAILABLE (Contradictory Logic Evidence: Divergent Fingerprints but Identical Equivalence)',
      cssClass: 'text-amber',
      altered: null,
      status: 'UNAVAILABLE',
    };
  }

  // 2. Contradictory Sigma logic equivalence and predicate influence trace
  if (alteredFlag === true && (fingerprintsIdentical || logicEq === 'IDENTICAL_EXECUTABLE_LOGIC')) {
    return {
      label: 'UNAVAILABLE (Contradictory Logic Evidence: Predicate Altered but Logic Equivalence Identical)',
      cssClass: 'text-amber',
      altered: null,
      status: 'UNAVAILABLE',
    };
  }

  if (alteredFlag === false && (!fingerprintsIdentical || logicEq !== 'IDENTICAL_EXECUTABLE_LOGIC')) {
    return {
      label: 'UNAVAILABLE (Contradictory Logic Evidence: Predicate Unaltered but Logic Divergent)',
      cssClass: 'text-amber',
      altered: null,
      status: 'UNAVAILABLE',
    };
  }

  if (alteredFlag === true && !fingerprintsIdentical && logicEq !== 'IDENTICAL_EXECUTABLE_LOGIC') {
    return {
      label: 'YES (Diverged)',
      cssClass: 'text-amber',
      altered: true,
      status: 'DIVERGED',
    };
  }

  if (alteredFlag === false && fingerprintsIdentical && logicEq === 'IDENTICAL_EXECUTABLE_LOGIC') {
    return {
      label: 'NO (Identical Logic)',
      cssClass: 'text-emerald',
      altered: false,
      status: 'IDENTICAL',
    };
  }

  return {
    label: 'UNAVAILABLE (Predicate Status Unrecorded)',
    cssClass: 'text-dim',
    altered: null,
    status: 'UNAVAILABLE',
  };
}
