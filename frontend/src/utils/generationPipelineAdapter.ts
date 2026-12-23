/**
 * Pure display adapter mapping backend GenerationStepResponse[] to PipelineStage[].
 * Does NOT perform calculations, invent stages, or convert missing data to success.
 */

import type { GenerationStepResponse } from '@/types/generation';
import type { PipelineStage } from '@/components/pipeline/PipelineStepper.vue';

export function normalizeStepStatus(
  rawStatus?: string | null
): PipelineStage['status'] {
  if (!rawStatus || typeof rawStatus !== 'string') {
    return 'NOT_AVAILABLE';
  }

  const s = rawStatus.trim().toUpperCase();

  switch (s) {
    case 'SUCCESS':
    case 'COMPLETED':
    case 'PASS':
      return 'SUCCESS';
    case 'FAILED':
    case 'FAILURE':
    case 'ERROR':
      return 'FAILED';
    case 'RUNNING':
    case 'IN_PROGRESS':
      return 'RUNNING';
    case 'SKIPPED':
      return 'SKIPPED';
    case 'NOT_AVAILABLE':
      return 'NOT_AVAILABLE';
    case 'PENDING':
      return 'PENDING';
    default:
      return 'NOT_AVAILABLE';
  }
}

/**
 * Adapt backend step responses into PipelineStage presentation objects.
 * Maintains verbatim duration_ms (null -> null, 0 -> 0) and metadata.
 */
export function adaptGenerationSteps(
  steps?: GenerationStepResponse[] | null
): PipelineStage[] {
  if (!steps || !Array.isArray(steps)) {
    return [];
  }

  return steps.map((step) => ({
    stageName: step.stage_name,
    status: normalizeStepStatus(step.status),
    durationMs: step.duration_ms,
    metadata: step.step_metadata,
  }));
}

