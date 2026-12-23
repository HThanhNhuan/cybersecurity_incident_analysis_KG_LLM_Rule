export type NormalizedRunStatus =
  | 'COMPLETED'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'ABSTAINED'
  | 'RUNNING'
  | 'PENDING'
  | 'UNKNOWN'

export type RunStatusCategory =
  | 'SUCCESS'
  | 'FAILED'
  | 'ABSTAINED'
  | 'ACTIVE'
  | 'UNKNOWN'

export type SemanticTone = 'green' | 'red' | 'amber' | 'blue' | 'slate'

export interface RunStatusPresentation {
  raw: string
  normalized: NormalizedRunStatus
  category: RunStatusCategory
  label: string
  tone: SemanticTone
  badgeVariant: 'success' | 'danger' | 'warning' | 'info' | 'neutral'
  isSuccess: boolean
  isAbstained: boolean
  isFailed: boolean
  isActive: boolean
  isUnknown: boolean
}

export type ExecutionOriginKey =
  | 'LIVE_GENERATION'
  | 'FROZEN_E2_RESEARCH_REPLAY'
  | 'FROZEN_DEMO'
  | 'UNKNOWN'

export interface ExecutionOriginPresentation {
  key: ExecutionOriginKey
  raw: string
  label: string
  shortLabel: string
  tone: SemanticTone
  badgeVariant: 'success' | 'info' | 'neutral' | 'warning'
  isOperationalLive: boolean
  isFrozenResearch: boolean
  isFrozenDemo: boolean
}

export function isSuccessfulRunStatus(status?: string | null): boolean {
  const norm = String(status ?? '').trim().toUpperCase()
  return norm === 'COMPLETED' || norm === 'SUCCEEDED'
}

export function normalizeRunStatus(status?: string | null): NormalizedRunStatus {
  const norm = String(status ?? '').trim().toUpperCase()
  if (norm === 'COMPLETED') return 'COMPLETED'
  if (norm === 'SUCCEEDED') return 'SUCCEEDED'
  if (norm === 'FAILED') return 'FAILED'
  if (norm === 'ABSTAINED') return 'ABSTAINED'
  if (norm === 'RUNNING') return 'RUNNING'
  if (norm === 'PENDING' || norm === 'QUEUED') return 'PENDING'
  return 'UNKNOWN'
}

export function getRunStatusPresentation(status?: string | null): RunStatusPresentation {
  const raw = String(status ?? '').trim() || 'UNKNOWN'
  const normalized = normalizeRunStatus(status)

  if (normalized === 'COMPLETED' || normalized === 'SUCCEEDED') {
    return {
      raw,
      normalized,
      category: 'SUCCESS',
      label: normalized === 'SUCCEEDED' ? 'Succeeded' : 'Completed',
      tone: 'green',
      badgeVariant: 'success',
      isSuccess: true,
      isAbstained: false,
      isFailed: false,
      isActive: false,
      isUnknown: false,
    }
  }
  if (normalized === 'ABSTAINED') {
    return {
      raw,
      normalized,
      category: 'ABSTAINED',
      label: 'Abstained',
      tone: 'amber',
      badgeVariant: 'warning',
      isSuccess: false,
      isAbstained: true,
      isFailed: false,
      isActive: false,
      isUnknown: false,
    }
  }
  if (normalized === 'FAILED') {
    return {
      raw,
      normalized,
      category: 'FAILED',
      label: 'Failed',
      tone: 'red',
      badgeVariant: 'danger',
      isSuccess: false,
      isAbstained: false,
      isFailed: true,
      isActive: false,
      isUnknown: false,
    }
  }
  if (normalized === 'RUNNING' || normalized === 'PENDING') {
    return {
      raw,
      normalized,
      category: 'ACTIVE',
      label: normalized === 'RUNNING' ? 'Running' : 'Pending',
      tone: 'blue',
      badgeVariant: 'info',
      isSuccess: false,
      isAbstained: false,
      isFailed: false,
      isActive: true,
      isUnknown: false,
    }
  }
  return {
    raw,
    normalized: 'UNKNOWN',
    category: 'UNKNOWN',
    label: raw === 'UNKNOWN' ? 'Unknown' : raw,
    tone: 'slate',
    badgeVariant: 'neutral',
    isSuccess: false,
    isAbstained: false,
    isFailed: false,
    isActive: false,
    isUnknown: true,
  }
}

export function normalizeExecutionOrigin(origin?: string | null): ExecutionOriginKey {
  const norm = String(origin ?? '').trim().toUpperCase()
  if (norm === 'LIVE_GENERATION' || norm === 'LIVE' || norm === 'OPERATIONAL_LIVE') {
    return 'LIVE_GENERATION'
  }
  if (norm === 'FROZEN_E2_RESEARCH_REPLAY' || norm === 'FROZEN_E2_REPLAY') {
    return 'FROZEN_E2_RESEARCH_REPLAY'
  }
  if (norm === 'FROZEN_DEMO' || norm === 'FROZEN_BASELINE' || norm === 'CONTROLLED_DEMO') {
    return 'FROZEN_DEMO'
  }
  return 'UNKNOWN'
}

export function getExecutionOriginPresentation(origin?: string | null): ExecutionOriginPresentation {
  const raw = String(origin ?? '').trim() || 'UNKNOWN'
  const key = normalizeExecutionOrigin(origin)

  if (key === 'LIVE_GENERATION') {
    return {
      key,
      raw,
      label: 'Live Generation',
      shortLabel: 'Live',
      tone: 'green',
      badgeVariant: 'success',
      isOperationalLive: true,
      isFrozenResearch: false,
      isFrozenDemo: false,
    }
  }
  if (key === 'FROZEN_E2_RESEARCH_REPLAY') {
    return {
      key,
      raw,
      label: 'Frozen E2 Research Replay',
      shortLabel: 'E2 Replay',
      tone: 'blue',
      badgeVariant: 'info',
      isOperationalLive: false,
      isFrozenResearch: true,
      isFrozenDemo: false,
    }
  }
  if (key === 'FROZEN_DEMO') {
    return {
      key,
      raw,
      label: 'Frozen Legacy Demo',
      shortLabel: 'Legacy Demo',
      tone: 'slate',
      badgeVariant: 'neutral',
      isOperationalLive: false,
      isFrozenResearch: false,
      isFrozenDemo: true,
    }
  }
  return {
    key: 'UNKNOWN',
    raw,
    label: 'Unclassified Origin',
    shortLabel: 'Unknown',
    tone: 'amber',
    badgeVariant: 'warning',
    isOperationalLive: false,
    isFrozenResearch: false,
    isFrozenDemo: false,
  }
}

export function resolveRuleOriginKey(
  rule?: { execution_origin?: string | null; generation_run_id?: string | null } | null,
  runs?: Array<{ id?: string; mode?: string | null; execution_origin?: string | null }> | null
): ExecutionOriginKey {
  if (!rule) return 'UNKNOWN'
  if (rule.execution_origin) {
    return normalizeExecutionOrigin(rule.execution_origin)
  }
  if (rule.generation_run_id && Array.isArray(runs)) {
    const matched = runs.find((r) => r.id === rule.generation_run_id)
    if (matched) {
      return normalizeExecutionOrigin(matched.execution_origin ?? matched.mode)
    }
  }
  return 'UNKNOWN'
}

export interface EvaluationAvailabilityPresentation {
  available: boolean
  label: string
  badgeVariant: 'success' | 'warning' | 'neutral'
  isHistoricalProjection: boolean
}

export function getEvaluationAvailabilityPresentation(params: {
  evaluationStatus?: string | null
  groundTruthStatus?: string | null
  benchmarkType?: string | null
}): EvaluationAvailabilityPresentation {
  const status = String(params.evaluationStatus ?? '').trim().toUpperCase()
  const benchmark = String(params.benchmarkType ?? '').trim().toUpperCase()
  const isHistoricalProjection =
    benchmark.includes('FROZEN') || benchmark.includes('E2') || benchmark.includes('LEDGER')

  if (status === 'EVALUATED' || status === 'COMPLETED') {
    return {
      available: true,
      label: isHistoricalProjection ? 'Historical Ledger Projected' : 'Evaluated',
      badgeVariant: 'success',
      isHistoricalProjection,
    }
  }
  if (status === 'UNAVAILABLE' || status === 'NO_GROUND_TRUTH') {
    return {
      available: false,
      label: 'Unavailable',
      badgeVariant: 'neutral',
      isHistoricalProjection,
    }
  }
  return {
    available: false,
    label: status || 'Not Evaluated',
    badgeVariant: 'warning',
    isHistoricalProjection,
  }
}
