export type NormalizedEventOutcomeStatus =
  | 'MATCH'
  | 'NO_MATCH'
  | 'INDETERMINATE'
  | 'SKIPPED'
  | 'ERROR'
  | 'UNKNOWN'

export interface NormalizedEventOutcome {
  eventId: string | null
  outcomeStatus: NormalizedEventOutcomeStatus
  isMatchedAlert: boolean
  ledgerCategory: string | null
  finalLabel: string | null
  reconciledOutcome: string | null
  isInconsistent: boolean
  inconsistencyReason: string | null
  rawRecord: Record<string, any>
}

function normalizeStatusToken(val: unknown): NormalizedEventOutcomeStatus | null {
  if (typeof val !== 'string') return null
  const upper = val.trim().toUpperCase()
  if (!upper) return null
  if (upper === 'MATCH' || upper === 'MATCHED') return 'MATCH'
  if (upper === 'NO_MATCH' || upper === 'UNMATCHED' || upper === 'NON_MATCH') return 'NO_MATCH'
  if (upper === 'INDETERMINATE' || upper === 'INSUFFICIENT_TELEMETRY') return 'INDETERMINATE'
  if (upper === 'SKIPPED') return 'SKIPPED'
  if (upper === 'ERROR' || upper === 'EXECUTION_ERROR' || upper === 'FAILED') return 'ERROR'
  if (upper === 'UNKNOWN') return 'UNKNOWN'
  return null
}

function normalizeBoolToken(val: unknown): NormalizedEventOutcomeStatus | null {
  if (val === true) return 'MATCH'
  if (val === false) return 'NO_MATCH'
  return null
}

function normalizeGroundTruthPolarity(label: string | null): 'POSITIVE' | 'NEGATIVE' | null {
  if (!label) return null
  const u = label.trim().toUpperCase()
  if (u === 'POSITIVE' || u === 'ATTACK' || u === 'MALICIOUS' || u === 'TRUE_POSITIVE_EXPECTED') return 'POSITIVE'
  if (u === 'NEGATIVE' || u === 'BENIGN' || u === 'CLEAN') return 'NEGATIVE'
  return null
}

/**
 * Source-aware normalized event outcome representation for both live replay
 * records and historical E2 ledger projections (FINAL01_285_EVENT_LEDGER.csv).
 *
 * - Never coerces nullable fields via Boolean truthiness.
 * - Never infers ground truth from replay matching.
 * - Preserves missing event identities and classifications as null without fabrication.
 * - Flags contradictory status fields instead of silently reconciling them.
 */
export function normalizeEventOutcomeRecord(
  record: Record<string, any> | null | undefined
): NormalizedEventOutcome {
  const row = record && typeof record === 'object' ? record : {}
  const rawId = row.event_uid ?? row.event_id
  const eventId = typeof rawId === 'string' && rawId.trim() ? rawId.trim() : typeof rawId === 'number' ? String(rawId) : null

  const ledgerCategory =
    typeof row.ledger_category === 'string' && row.ledger_category.trim()
      ? row.ledger_category.trim()
      : null
  const finalLabel =
    typeof row.final_label === 'string' && row.final_label.trim()
      ? row.final_label.trim()
      : typeof row.ground_truth_label === 'string' && row.ground_truth_label.trim()
        ? row.ground_truth_label.trim()
        : typeof row.expected_label === 'string' && row.expected_label.trim()
          ? row.expected_label.trim()
          : null
  const reconciledOutcome =
    typeof row.reconciled_outcome === 'string' && row.reconciled_outcome.trim()
      ? row.reconciled_outcome.trim()
      : typeof row.classification === 'string' && row.classification.trim()
        ? row.classification.trim()
        : typeof row.alert_classification === 'string' && row.alert_classification.trim()
          ? row.alert_classification.trim()
          : null

  const replayStatusTok = normalizeStatusToken(row.replay_status)
  const engineStatusTok = normalizeStatusToken(row.engine_status)
  const genericStatusTok = normalizeStatusToken(row.status)
  const explicitStatus = replayStatusTok ?? engineStatusTok ?? genericStatusTok

  const matchedBool = normalizeBoolToken(row.matched)
  const predPosBool = normalizeBoolToken(row.predicted_positive)
  const boolPrediction = matchedBool ?? predPosBool

  const hasExecutionError = Boolean(row.execution_error)
  const contradictions: string[] = []

  // 1. replay_status vs engine_status
  if (replayStatusTok && engineStatusTok && replayStatusTok !== engineStatusTok) {
    contradictions.push(`replay_status=${replayStatusTok} contradicts engine_status=${engineStatusTok}`)
  }

  // 2. matched vs predicted_positive
  if (matchedBool && predPosBool && matchedBool !== predPosBool) {
    contradictions.push(`matched=${row.matched} contradicts predicted_positive=${row.predicted_positive}`)
  }

  // 3. explicit status vs boolean prediction
  if (explicitStatus && boolPrediction && explicitStatus !== boolPrediction) {
    contradictions.push(`explicit status=${explicitStatus} contradicts boolean prediction=${boolPrediction}`)
  }

  // 4. SKIPPED ledger_category vs MATCH
  if (ledgerCategory?.toUpperCase() === 'SKIPPED' && (explicitStatus === 'MATCH' || boolPrediction === 'MATCH')) {
    contradictions.push('ledger_category=SKIPPED contradicts MATCH outcome')
  }

  // 5. Execution error vs incompatible successful outcomes
  const upperRec = reconciledOutcome?.toUpperCase() ?? null
  if (
    hasExecutionError &&
    ((explicitStatus && explicitStatus !== 'ERROR' && explicitStatus !== 'INDETERMINATE') ||
      upperRec === 'TP' ||
      upperRec === 'FP' ||
      upperRec === 'TN' ||
      upperRec === 'FN')
  ) {
    contradictions.push(`execution_error present alongside incompatible outcome (${explicitStatus || upperRec})`)
  }

  // 6. Ground-truth label vs reconciled TP/FP/TN/FN classification
  const gtPolarity = normalizeGroundTruthPolarity(finalLabel)
  if (gtPolarity && upperRec) {
    if (gtPolarity === 'POSITIVE' && (upperRec === 'FP' || upperRec === 'TN')) {
      contradictions.push(`positive ground truth (${finalLabel}) contradicts classification=${upperRec}`)
    } else if (gtPolarity === 'NEGATIVE' && (upperRec === 'TP' || upperRec === 'FN')) {
      contradictions.push(`negative ground truth (${finalLabel}) contradicts classification=${upperRec}`)
    }
  }

  // 7. Reconciled TP/FP/TN/FN vs MATCH/NO_MATCH
  if (upperRec && explicitStatus) {
    if ((upperRec === 'TP' || upperRec === 'FP') && explicitStatus === 'NO_MATCH') {
      contradictions.push(`reconciled_outcome=${upperRec} contradicts status=NO_MATCH`)
    } else if ((upperRec === 'TN' || upperRec === 'FN') && explicitStatus === 'MATCH') {
      contradictions.push(`reconciled_outcome=${upperRec} contradicts status=MATCH`)
    }
  }

  const isInconsistent = contradictions.length > 0
  const inconsistencyReason = isInconsistent ? contradictions.join('; ') : null

  let outcomeStatus: NormalizedEventOutcomeStatus = 'UNKNOWN'
  if (hasExecutionError && !explicitStatus) {
    outcomeStatus = 'ERROR'
  } else if (explicitStatus) {
    outcomeStatus = explicitStatus
  } else if (ledgerCategory?.toUpperCase() === 'SKIPPED') {
    outcomeStatus = 'SKIPPED'
  } else if (boolPrediction) {
    outcomeStatus = boolPrediction
  }

  return {
    eventId,
    outcomeStatus,
    isMatchedAlert: outcomeStatus === 'MATCH' && !isInconsistent,
    ledgerCategory,
    finalLabel,
    reconciledOutcome,
    isInconsistent,
    inconsistencyReason,
    rawRecord: row,
  }
}
