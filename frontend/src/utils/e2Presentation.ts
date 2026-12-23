/**
 * Typed presentation selectors for retained E2 (task03j_e2_brgdg_v1) investigations.
 * Transforms authoritative backend API fields into readable phase summaries
 * without duplicating backend scientific decision logic or defaulting missing data to 0.
 */

export type Phase5EvaluationState =
  | 'NO_UPSTREAM_RULE'
  | 'GENERATION_RUNNING'
  | 'RULE_NOT_EVALUATED'
  | 'EVALUATION_RUNNING'
  | 'EVALUATION_COMPLETED'
  | 'EVALUATION_UNAVAILABLE_OR_FAILED';

export function isRetainedE2Run(run: Record<string, any> | null | undefined): boolean {
  return Boolean(run && run.generation_architecture === 'task03j_e2_brgdg_v1');
}

export function formatCountOrNotRecorded(val: number | null | undefined): string {
  return typeof val === 'number' && !Number.isNaN(val) ? String(val) : 'NOT_RECORDED';
}

export function derivePhase2OriginCounts(e2Inv: Record<string, any> | null | undefined): {
  total: number | null;
  flat: number | null;
  graphOnly: number | null;
  dual: number | null;
  unknown: number | null;
  graphInPrompt: number | null;
} {
  if (!e2Inv || !e2Inv.artifact_bundle_available) {
    return { total: null, flat: null, graphOnly: null, dual: null, unknown: null, graphInPrompt: null };
  }
  const disp = e2Inv.evidence_origin_disposition || {};
  const counts = disp.origin_counts || {};
  return {
    total: typeof disp.reference_count === 'number' ? disp.reference_count : null,
    flat: typeof counts.flat === 'number' ? counts.flat : null,
    graphOnly: typeof counts.graph_only === 'number' ? counts.graph_only : null,
    dual: typeof counts.dual === 'number' ? counts.dual : null,
    unknown: typeof counts.unknown === 'number' ? counts.unknown : null,
    graphInPrompt: typeof disp.graph_evidence_in_prompt_count === 'number' ? disp.graph_evidence_in_prompt_count : null,
  };
}

export function derivePhase5EvaluationState(params: {
  run: Record<string, any> | null | undefined;
  rule: Record<string, any> | null | undefined;
  evaluations: Record<string, any>[] | null | undefined;
  evaluationsState?: string;
}): {
  state: Phase5EvaluationState;
  label: string;
  description: string;
} {
  const { run, rule, evaluations, evaluationsState } = params;
  if (run?.status === 'RUNNING') {
    return {
      state: 'GENERATION_RUNNING',
      label: 'GENERATION_RUNNING',
      description: 'Rule generation is currently in progress. Evaluation becomes eligible after a verified Sigma rule is produced.',
    };
  }
  if (!rule) {
    return {
      state: 'NO_UPSTREAM_RULE',
      label: 'NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE',
      description:
        run?.status === 'ABSTAINED'
          ? 'No Sigma rule was produced because the run deterministically abstained upstream.'
          : 'No Sigma rule was produced because upstream verification or compilation did not succeed.',
    };
  }
  if (evaluationsState === 'REQUEST_FAILURE' || evaluationsState === 'MALFORMED') {
    return {
      state: 'EVALUATION_UNAVAILABLE_OR_FAILED',
      label: 'EVALUATION_UNAVAILABLE',
      description: 'Evaluation records could not be retrieved cleanly from the backend.',
    };
  }
  const latest = Array.isArray(evaluations) && evaluations.length > 0 ? evaluations[0] : null;
  if (!latest) {
    return {
      state: 'RULE_NOT_EVALUATED',
      label: 'NOT_EVALUATED',
      description: 'A verified Sigma rule exists, and no downstream telemetry evaluation has been executed for it yet.',
    };
  }
  const st = String(latest.evaluation_status || latest.status || '').toUpperCase();
  if (st === 'NOT_EVALUATED') {
    return {
      state: 'RULE_NOT_EVALUATED',
      label: 'NOT_EVALUATED',
      description: 'A verified Sigma rule exists, and no downstream telemetry evaluation has been executed for it yet.',
    };
  }
  if (st === 'GROUND_TRUTH_UNAVAILABLE') {
    return {
      state: 'EVALUATION_UNAVAILABLE_OR_FAILED',
      label: 'GROUND_TRUTH_UNAVAILABLE',
      description: 'Downstream evaluation could not compute metrics because no approved ground-truth dataset was attached.',
    };
  }
  if (st === 'RUNNING' || st === 'IN_PROGRESS' || st === 'PENDING') {
    return {
      state: 'EVALUATION_RUNNING',
      label: 'EVALUATION_RUNNING',
      description: 'Downstream telemetry evaluation is currently running.',
    };
  }
  if (
    st === 'FAILED' ||
    st === 'ERROR' ||
    st === 'EXECUTION_UNAVAILABLE' ||
    st === 'TELEMETRY_UNAVAILABLE' ||
    st === 'LEAKAGE_EXCLUDED'
  ) {
    return {
      state: 'EVALUATION_UNAVAILABLE_OR_FAILED',
      label: 'EVALUATION_FAILED',
      description: 'Downstream evaluation failed to complete.',
    };
  }
  if (st === 'EVALUATED' || st === 'PARTIALLY_EVALUATED') {
    return {
      state: 'EVALUATION_COMPLETED',
      label: st === 'PARTIALLY_EVALUATED' ? 'PARTIALLY_EVALUATED' : 'EVALUATION_COMPLETED',
      description:
        st === 'PARTIALLY_EVALUATED'
          ? 'Downstream evaluation completed with partial scientific status.'
          : 'Downstream evaluation completed for this rule.',
    };
  }
  return {
    state: 'EVALUATION_UNAVAILABLE_OR_FAILED',
    label: st || 'EVALUATION_UNAVAILABLE',
    description: 'Downstream evaluation status is not in a recognized completed state.',
  };
}
