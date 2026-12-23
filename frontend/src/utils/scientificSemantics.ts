/**
 * Scientific semantics, authoritative status resolvers, and validation helpers for Phase 2.
 * Strictly adheres to empirical detection engineering and thesis provenance invariants.
 */
import type { ResearchIntegrationTrace } from '@/types/research';

export type ContextResolvedStatus =
  | 'SUCCESS'
  | 'EXECUTED'
  | 'FAILED'
  | 'SKIPPED'
  | 'NOT_AVAILABLE'
  | 'NOT_RECORDED'
  | 'INCOMPLETE';

export interface ContextStatusResult {
  status: ContextResolvedStatus;
  badgeText: string;
  badgeClass: string;
  slotCount: number | null;
  warning?: string;
}

/**
 * Authoritatively resolves Stage 7 Context Construction status.
 * Never presents a run as successful merely because a trace object or empty list exists.
 */
export function resolveContextStatus(trace: ResearchIntegrationTrace | null | undefined): ContextStatusResult {
  if (!trace) {
    return {
      status: 'NOT_RECORDED',
      badgeText: 'NOT_RECORDED',
      badgeClass: 'sf-chip-muted',
      slotCount: null,
    };
  }

  // Check frozen demo projection or explicit mode
  const mode = trace.mode;
  const isFrozen =
    mode === 'FROZEN_DEMO' ||
    mode === 'FROZEN_RECORDED_ARTIFACT' ||
    trace.generation_architecture === 'FROZEN_DEMO_PROJECTED' ||
    (trace.ticket_id && ['CASE-01', 'CASE-02', 'CASE-03'].includes(trace.ticket_id));

  const rawStatus = trace.context?.context_status;

  if (isFrozen || rawStatus === 'NOT_AVAILABLE') {
    return {
      status: 'NOT_AVAILABLE',
      badgeText: 'NOT_AVAILABLE',
      badgeClass: 'sf-chip-neutral',
      slotCount: null,
    };
  }

  if (rawStatus === 'SKIPPED') {
    return {
      status: 'SKIPPED',
      badgeText: 'SKIPPED',
      badgeClass: 'sf-chip-skipped',
      slotCount: null,
    };
  }

  if (rawStatus === 'FAILED' || trace.failure?.failed_stage === 'CONTEXT_BUILT') {
    return {
      status: 'FAILED',
      badgeText: 'CONTEXT_CONSTRUCTION_FAILED',
      badgeClass: 'sf-chip-failed',
      slotCount: null,
    };
  }

  if (rawStatus === 'SUCCESS' || rawStatus === 'COMPLETED') {
    const included = trace.context?.included_evidence_ids;
    if (!Array.isArray(included)) {
      return {
        status: 'INCOMPLETE',
        badgeText: 'INCOMPLETE',
        badgeClass: 'sf-chip-amber',
        slotCount: null,
        warning: 'Stage 7 recorded SUCCESS but included_evidence_ids array is absent.',
      };
    }
    return {
      status: 'SUCCESS',
      badgeText: `CONTEXT_CONSTRUCTION_SUCCESS (${included.length} SLOTS)`,
      badgeClass: 'sf-chip-success',
      slotCount: included.length,
    };
  }

  // EXECUTED indicates execution outcome without verifying payload contract
  if (rawStatus === 'EXECUTED') {
    const included = trace.context?.included_evidence_ids;
    const count = Array.isArray(included) ? included.length : null;
    return {
      status: 'EXECUTED',
      badgeText: count !== null ? `CONTEXT_CONSTRUCTION_EXECUTED (${count} SLOTS)` : 'CONTEXT_CONSTRUCTION_EXECUTED',
      badgeClass: 'sf-chip-neutral',
      slotCount: count,
    };
  }

  if (!rawStatus) {
    return {
      status: 'NOT_RECORDED',
      badgeText: 'NOT_RECORDED',
      badgeClass: 'sf-chip-muted',
      slotCount: null,
    };
  }

  return {
    status: 'NOT_RECORDED',
    badgeText: `STAGE 7 ${rawStatus}`,
    badgeClass: 'sf-chip-muted',
    slotCount: null,
  };
}

/**
 * Validates and formats stage duration values.
 * Uses Number.isFinite for numeric validation.
 * Preserves valid 0 ms; rejects negative, NaN, or non-finite numbers.
 */
export function formatDuration(durationMs: number | null | undefined): string {
  if (durationMs === null || durationMs === undefined) {
    return 'NOT_RECORDED';
  }
  if (!Number.isFinite(durationMs) || durationMs < 0) {
    return 'INVALID_DURATION';
  }
  return `${durationMs} ms`;
}

/**
 * Formats count metrics with explicit distinction between 0 and unrecorded.
 */
export function formatCount(count: number | null | undefined, labelSuffix = ''): string {
  if (count === null || count === undefined) {
    return 'NOT_RECORDED';
  }
  return `${count}${labelSuffix ? ' ' + labelSuffix : ''}`;
}

/**
 * Resolves Knowledge Graph runtime availability semantics.
 * Strictly separates unexpected runtime unavailability from intentional experimental ablation.
 */
export function resolveKgProvenanceNote(trace: ResearchIntegrationTrace | null | undefined): {
  isUnavailable: boolean;
  isIntentionalBypass: boolean;
  label: string;
  description: string;
} {
  const kgTrace = trace?.knowledge_graph;
  const status = kgTrace?.kg_execution_status;

  // 1. Authoritative runtime failure or explicit flat retrieval fallback
  if (status === 'NOT_AVAILABLE_FLAT_RETRIEVAL' || (trace?.failure?.public_error_code === 'RUNTIME_KG_NOT_AVAILABLE')) {
    return {
      isUnavailable: true,
      isIntentionalBypass: false,
      label: 'Runtime KG unavailable — flat retrieval fallback',
      description: 'The Knowledge Graph service was unreachable during execution. System fell back to flat retrieval without fabricating graph edges or synthetic confidence weights.',
    };
  }

  // 2. Intentional experimental ablation (No-KG baseline / bypass mode)
  const arch = trace?.generation_architecture || '';
  const mode = trace?.mode || '';
  const isIntentionalNoKg = arch.includes('NO_KG') || arch.includes('A0') || mode.includes('NO_KG') || (trace as any)?.ablation_type === 'NO_KG';
  if (isIntentionalNoKg) {
    return {
      isUnavailable: true,
      isIntentionalBypass: true,
      label: 'Intentional No-KG ablation baseline',
      description: 'Controlled experimental evaluation run without Knowledge Graph expansion to benchmark direct model retrieval and generation.',
    };
  }

  // 3. Stage 5 Skipped (requires explicit failure evidence before attributing to upstream)
  if (status === 'SKIPPED') {
    const isUpstreamFailed = trace?.retrieval?.retrieval_status === 'FAILED' || trace?.failure?.failed_stage === 'RETRIEVAL_COMPLETED';
    return {
      isUnavailable: true,
      isIntentionalBypass: false,
      label: isUpstreamFailed ? 'Stage 5 Skipped (Upstream Retrieval Blocked)' : 'Stage 5 Skipped',
      description: isUpstreamFailed
        ? 'Stage 4 Hybrid Retrieval encountered an application blocker; downstream graph traversal was halted.'
        : 'Stage 5 Knowledge Graph traversal was recorded as SKIPPED during pipeline execution.',
    };
  }

  // 4. NOT_AVAILABLE (requires explicit frozen mode or case evidence before claiming frozen provenance)
  if (status === 'NOT_AVAILABLE') {
    const isFrozenCase =
      mode === 'FROZEN_DEMO' ||
      mode === 'FROZEN_RECORDED_ARTIFACT' ||
      arch === 'FROZEN_DEMO_PROJECTED' ||
      (trace?.ticket_id && ['CASE-01', 'CASE-02', 'CASE-03'].includes(trace.ticket_id));

    return {
      isUnavailable: true,
      isIntentionalBypass: false,
      label: isFrozenCase ? 'Stage 5 Artifacts Not Recorded (Frozen Demo)' : 'Stage 5 Artifacts Not Available',
      description: isFrozenCase
        ? 'Frozen demo benchmark cases project verified Sigma rules directly from research checkpoint f38dd00 without reconstructing intermediate graph steps.'
        : 'Stage 5 Knowledge Graph intermediate artifacts are not available in the recorded execution record.',
    };
  }

  // 5. Explicitly recorded traversal with evidence of traversed edges or paths
  if (status === 'EXECUTED' || status === 'SUCCESS' || status === 'COMPLETED') {
    return {
      isUnavailable: false,
      isIntentionalBypass: false,
      label: 'Knowledge Graph Traversal Recorded',
      description: 'Relational entity traversal expanding observed observables to ATT&CK tactics, techniques, and tools.',
    };
  }

  // 6. Missing, unrecorded, or unknown status
  return {
    isUnavailable: true,
    isIntentionalBypass: false,
    label: status ? `Stage 5 ${status}` : 'Stage 5 Telemetry Not Recorded',
    description: status
      ? `Knowledge Graph execution status recorded as ${status}.`
      : 'No authoritative Knowledge Graph execution telemetry was recorded for this run.',
  };
}

/**
 * Resolves the explanation for KG Prompt Injection.
 * Strictly separates empirical telemetry from speculative claims.
 * Never claims reasoning paths were not injected merely because array is empty or unrecorded.
 */
export function resolveKgPromptInjectionExplanation(status: string | null | undefined): string {
  if (!status || status === 'KG_PROMPT_INJECTION_NOT_RECORDED' || status === 'NOT_RECORDED') {
    return 'Available execution telemetry does not establish whether Knowledge Graph reasoning paths were injected into the LLM prompt.';
  }
  if (status === 'INJECTED' || status === 'TRUE' || status === 'KG_PROMPT_INJECTED') {
    return 'Knowledge Graph reasoning paths were recorded as injected into the LLM prompt.';
  }
  if (status === 'NOT_INJECTED' || status === 'FALSE' || status === 'KG_PROMPT_NOT_INJECTED') {
    return 'Knowledge Graph reasoning paths were explicitly recorded as not injected into the LLM prompt.';
  }
  return `Prompt injection telemetry status recorded as ${status}.`;
}

/**
 * Calculates complete Phase 2 duration total adhering to scientific completion conditions.
 * Uses Number.isFinite for strict numeric validation.
 * Preserves legitimate 0 ms.
 * Only reports an authoritative complete total when all 4 canonical Phase 2 stages
 * (Stages 4, 5, 6, 7) are present with finite non-negative durations AND stageStatuses
 * are provided with all 4 stages having SUCCESS or COMPLETED status.
 * Missing stage statuses or missing/invalid/non-success stages must NEVER produce an authoritative complete total.
 * If any stage is missing, incomplete, skipped, failed, or partially recorded, labels sum explicitly as partial.
 */
export function calculatePhase2TotalDuration(
  stageDurations: (number | null | undefined)[],
  stageStatuses?: (string | null | undefined)[]
): {
  value: number | null;
  label: string;
  isPartial: boolean;
} {
  if (!Array.isArray(stageDurations) || stageDurations.length === 0) {
    return { value: null, label: 'NOT_RECORDED', isPartial: false };
  }

  const validDurations: number[] = [];
  let hasMissingOrInvalid = false;

  for (const d of stageDurations) {
    if (d !== null && d !== undefined && Number.isFinite(d) && d >= 0) {
      validDurations.push(d);
    } else {
      hasMissingOrInvalid = true;
    }
  }

  // Must have exactly 4 canonical stages to ever be a complete Phase 2 total
  if (stageDurations.length !== 4) {
    hasMissingOrInvalid = true;
  }

  // Missing stage statuses must NEVER produce an authoritative complete total
  if (!stageStatuses || !Array.isArray(stageStatuses) || stageStatuses.length !== 4) {
    hasMissingOrInvalid = true;
  } else {
    const anyIncomplete = stageStatuses.some((st) => {
      const s = (st || '').toUpperCase();
      return s !== 'SUCCESS' && s !== 'COMPLETED';
    });
    if (anyIncomplete) {
      hasMissingOrInvalid = true;
    }
  }

  if (validDurations.length === 0) {
    return { value: null, label: 'NOT_RECORDED', isPartial: false };
  }

  const sum = validDurations.reduce((acc, curr) => acc + curr, 0);

  if (hasMissingOrInvalid) {
    return {
      value: sum,
      label: `${sum} ms (partial)`,
      isPartial: true,
    };
  }

  return {
    value: sum,
    label: `${sum} ms`,
    isPartial: false,
  };
}

export {
  parsePathExplanation,
  matchesEdgeInPath,
  matchesNodeInPath,
  type ParsedPath,
  type PathTransition,
} from './pathParsing';

