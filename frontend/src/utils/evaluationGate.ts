/**
 * Single Canonical Ground-Truth Gate (AW-07 B4 Directive).
 * Consolidates evaluation eligibility, ineligibility reasons, safe integer counts,
 * zero-denominator semantics, and contradiction checking across the entire application.
 */

export interface EvaluationData {
  id?: string;
  rule_id?: string;
  evaluation_status?: string | null;
  status?: string | null;
  ground_truth_status?: string | null;
  benchmark_type?: string | null;
  leakage_status?: string | null;
  dataset_name?: string | null;
  tp?: number | null;
  fp?: number | null;
  tn?: number | null;
  fn?: number | null;
  precision?: number | null;
  recall?: number | null;
  f1_score?: number | null;
  false_positive_rate?: number | null;
  evidence_card_json?: Record<string, unknown> | null;
  evaluated_at?: string | null;
  created_at?: string | null;
}

export interface MetricCalculation {
  value: number | null;
  isZeroDenominator: boolean;
  recordedValue: number | null;
  discrepancy: boolean;
  formula: string;
}

export interface GroundTruthGateResult {
  isEligible: boolean;
  ineligibilityReason: string | null;
  countsComplete: boolean;
  isGroundTruthAvailable: boolean;
  isEvaluatedStatus: boolean;
  isBenchmarkTypeRecorded: boolean;
  isLeakageStatusRecorded: boolean;
  matrixSum: number | null;
  independentEventsEvaluated: number | null;
  hasCountContradiction: boolean;
  contradictionReason: string | null;
  precision: MetricCalculation;
  recall: MetricCalculation;
  f1: MetricCalculation;
  fpr: MetricCalculation;
}

function isValidSafeCount(val: unknown): val is number {
  return typeof val === 'number' && Number.isSafeInteger(val) && val >= 0;
}

/**
 * Evaluates the authoritative Ground-Truth Gate contract.
 * Exposes classification metrics ONLY when:
 * 1. ground_truth_status === "AVAILABLE"
 * 2. evaluation_status === "EVALUATED"
 * 3. tp, fp, tn, fn are all present as valid non-negative safe integers
 * 4. benchmark_type is recorded
 * 5. leakage_status is recorded
 */
export function evaluateGroundTruthGate(
  evaluation: EvaluationData | null | undefined,
  independentEventsEvaluated?: number | null
): GroundTruthGateResult {
  const defaultMetric = (formula: string): MetricCalculation => ({
    value: null,
    isZeroDenominator: false,
    recordedValue: null,
    discrepancy: false,
    formula,
  });

  const emptyResult: GroundTruthGateResult = {
    isEligible: false,
    ineligibilityReason: 'No evaluation run recorded for this rule.',
    countsComplete: false,
    isGroundTruthAvailable: false,
    isEvaluatedStatus: false,
    isBenchmarkTypeRecorded: false,
    isLeakageStatusRecorded: false,
    matrixSum: null,
    independentEventsEvaluated: independentEventsEvaluated ?? null,
    hasCountContradiction: false,
    contradictionReason: null,
    precision: defaultMetric('TP / (TP + FP)'),
    recall: defaultMetric('TP / (TP + FN)'),
    f1: defaultMetric('2 * TP / (2 * TP + FP + FN)'),
    fpr: defaultMetric('FP / (FP + TN)'),
  };

  if (!evaluation || typeof evaluation !== 'object' || Array.isArray(evaluation)) {
    return emptyResult;
  }

  // Reject malformed status values without throwing exceptions
  const gtStatus = typeof evaluation.ground_truth_status === 'string'
    ? evaluation.ground_truth_status.trim().toUpperCase()
    : '';
  const isGtAvail = gtStatus === 'AVAILABLE';

  const rawEvalStatusStr = typeof evaluation.evaluation_status === 'string'
    ? evaluation.evaluation_status
    : typeof evaluation.status === 'string'
      ? evaluation.status
      : '';
  const rawEvalStatus = rawEvalStatusStr.trim().toUpperCase();
  const isEvalStatus = rawEvalStatus === 'EVALUATED';

  // Validate safe integer counts
  const countsValidTypes =
    isValidSafeCount(evaluation.tp) &&
    isValidSafeCount(evaluation.fp) &&
    isValidSafeCount(evaluation.tn) &&
    isValidSafeCount(evaluation.fn);

  // Validate safe arithmetic for matrix sums
  let matrixSum: number | null = null;
  let isSafeMatrixSum = false;
  if (countsValidTypes) {
    const sum = (evaluation.tp as number) + (evaluation.fp as number) + (evaluation.tn as number) + (evaluation.fn as number);
    if (Number.isSafeInteger(sum) && sum >= 0) {
      matrixSum = sum;
      isSafeMatrixSum = true;
    }
  }

  const countsComplete = countsValidTypes && isSafeMatrixSum;

  const isBenchmarkRecorded = typeof evaluation.benchmark_type === 'string' && evaluation.benchmark_type.trim() !== '';
  const isLeakageRecorded = typeof evaluation.leakage_status === 'string' && evaluation.leakage_status.trim() !== '';

  // Check event count contradiction if independent total is available
  // Distinguish absent independent totals from present malformed totals
  let hasCountContradiction = false;
  let contradictionReason: string | null = null;
  if (independentEventsEvaluated !== undefined && independentEventsEvaluated !== null) {
    if (!isValidSafeCount(independentEventsEvaluated)) {
      hasCountContradiction = true;
      contradictionReason = typeof independentEventsEvaluated === 'number'
        ? `Malformed independent evaluated events total (${independentEventsEvaluated}): expected non-negative safe integer.`
        : `Malformed independent evaluated events total: expected non-negative safe integer, received ${typeof independentEventsEvaluated}.`;
    } else if (matrixSum !== null && independentEventsEvaluated !== matrixSum) {
      hasCountContradiction = true;
      contradictionReason = `Independent evaluated events total (${independentEventsEvaluated}) contradicts confusion matrix sum (${matrixSum}).`;
    }
  }

  // Determine gate eligibility and ineligibility reason
  let isEligible = false;
  let ineligibilityReason: string | null = null;

  if (!isGtAvail) {
    ineligibilityReason = 'Ground truth unavailable. Classification metrics (Precision, Recall, F1, FPR) cannot be calculated without authoritative ground truth labels.';
  } else if (!isEvalStatus) {
    if (rawEvalStatus === 'PARTIALLY_EVALUATED') {
      ineligibilityReason = 'Evaluation status is PARTIALLY_EVALUATED (expected EVALUATED). Metrics are withheld.';
    } else {
      ineligibilityReason = `Evaluation status is ${rawEvalStatus || 'NOT_RECORDED'} (expected EVALUATED). Metrics are withheld.`;
    }
  } else if (!countsComplete) {
    ineligibilityReason = countsValidTypes && !isSafeMatrixSum
      ? 'Unsafe arithmetic overflow in confusion matrix counts. Metrics are withheld.'
      : 'Incomplete confusion matrix counts. One or more of TP, FP, TN, FN are unrecorded or negative.';
  } else if (!isBenchmarkRecorded) {
    ineligibilityReason = 'Benchmark type is unrecorded. Evaluation scope and methodology cannot be verified.';
  } else if (!isLeakageRecorded) {
    ineligibilityReason = 'Leakage status is unrecorded. Independent data-leakage assessment is missing.';
  } else if (hasCountContradiction) {
    ineligibilityReason = contradictionReason || 'Authoritative evaluated-event total contradicts confusion matrix sum. Metrics are withheld.';
  } else {
    isEligible = true;
  }

  // Calculate metric values and zero-denominator states with safe arithmetic
  const tp = countsComplete ? (evaluation.tp as number) : 0;
  const fp = countsComplete ? (evaluation.fp as number) : 0;
  const tn = countsComplete ? (evaluation.tn as number) : 0;
  const fn = countsComplete ? (evaluation.fn as number) : 0;

  // Precision: TP / (TP + FP)
  const precDenom = tp + fp;
  const isPrecDenomSafe = Number.isSafeInteger(precDenom) && precDenom >= 0;
  const precZeroDenom = countsComplete && isPrecDenomSafe && precDenom === 0;
  const calcPrec = isEligible && isPrecDenomSafe && !precZeroDenom ? tp / precDenom : null;
  const recPrec = typeof evaluation.precision === 'number' && Number.isFinite(evaluation.precision) ? evaluation.precision : null;
  const precDiscrepancy = calcPrec !== null && recPrec !== null && Math.abs(calcPrec - recPrec) > 0.02;

  // Recall: TP / (TP + FN)
  const recDenom = tp + fn;
  const isRecDenomSafe = Number.isSafeInteger(recDenom) && recDenom >= 0;
  const recZeroDenom = countsComplete && isRecDenomSafe && recDenom === 0;
  const calcRec = isEligible && isRecDenomSafe && !recZeroDenom ? tp / recDenom : null;
  const recRecall = typeof evaluation.recall === 'number' && Number.isFinite(evaluation.recall) ? evaluation.recall : null;
  const recallDiscrepancy = calcRec !== null && recRecall !== null && Math.abs(calcRec - recRecall) > 0.02;

  // F1 Score: 2 * TP / (2 * TP + FP + FN)
  const f1Denom = 2 * tp + fp + fn;
  const isF1DenomSafe = Number.isSafeInteger(f1Denom) && f1Denom >= 0;
  const f1ZeroDenom = countsComplete && isF1DenomSafe && f1Denom === 0;
  let calcF1: number | null = null;
  if (isEligible && isF1DenomSafe && !f1ZeroDenom) {
    calcF1 = (2 * tp) / f1Denom;
  }
  const recF1 = typeof evaluation.f1_score === 'number' && Number.isFinite(evaluation.f1_score) ? evaluation.f1_score : null;
  const f1Discrepancy = calcF1 !== null && recF1 !== null && Math.abs(calcF1 - recF1) > 0.02;

  // False Positive Rate: FP / (FP + TN)
  const fprDenom = fp + tn;
  const isFprDenomSafe = Number.isSafeInteger(fprDenom) && fprDenom >= 0;
  const fprZeroDenom = countsComplete && isFprDenomSafe && fprDenom === 0;
  const calcFPR = isEligible && isFprDenomSafe && !fprZeroDenom ? fp / fprDenom : null;
  const recFPR = typeof evaluation.false_positive_rate === 'number' && Number.isFinite(evaluation.false_positive_rate) ? evaluation.false_positive_rate : null;
  const fprDiscrepancy = calcFPR !== null && recFPR !== null && Math.abs(calcFPR - recFPR) > 0.02;

  return {
    isEligible,
    ineligibilityReason,
    countsComplete,
    isGroundTruthAvailable: isGtAvail,
    isEvaluatedStatus: isEvalStatus,
    isBenchmarkTypeRecorded: isBenchmarkRecorded,
    isLeakageStatusRecorded: isLeakageRecorded,
    matrixSum,
    independentEventsEvaluated: independentEventsEvaluated ?? null,
    hasCountContradiction,
    contradictionReason,
    precision: {
      value: calcPrec,
      isZeroDenominator: precZeroDenom,
      recordedValue: recPrec,
      discrepancy: precDiscrepancy,
      formula: 'TP / (TP + FP)',
    },
    recall: {
      value: calcRec,
      isZeroDenominator: recZeroDenom,
      recordedValue: recRecall,
      discrepancy: recallDiscrepancy,
      formula: 'TP / (TP + FN)',
    },
    f1: {
      value: calcF1,
      isZeroDenominator: f1ZeroDenom,
      recordedValue: recF1,
      discrepancy: f1Discrepancy,
      formula: '2 * TP / (2 * TP + FP + FN)',
    },
    fpr: {
      value: calcFPR,
      isZeroDenominator: fprZeroDenom,
      recordedValue: recFPR,
      discrepancy: fprDiscrepancy,
      formula: 'FP / (FP + TN)',
    },
  };
}
