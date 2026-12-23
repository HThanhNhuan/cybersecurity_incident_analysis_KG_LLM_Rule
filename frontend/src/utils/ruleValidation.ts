import type { GenerationRunResponse } from '@/types/generation';

export type RuleValidationState = 'verified' | 'failed' | 'recorded' | 'none';

export interface RuleOutcomeInfo {
  state: RuleValidationState;
  text: string;
  cls: string;
  dotCls: string;
  link: string | null;
}

/**
 * Authoritatively determines rule outcome and pySigma validation state for a generation run.
 * Differentiates 4 states:
 * 1. verified: pySigma validation confirmed successful (emerald indicator)
 * 2. failed: pySigma validation reported failure/syntax errors (rose indicator)
 * 3. recorded: rule exists but unvalidated / validation status unknown (neutral cyan link, slate indicator)
 * 4. none: no rule linked / validation unavailable (muted slate text)
 *
 * Strict Invariants (APP-4.3 Batch 1A Final Source-Accuracy Patch):
 * - Artifact existence is NOT validation success.
 * - Successful step status alone is NOT validation success.
 * - Recorded rule ID alone is NOT validation success.
 * - Mismatched step generation_run_id is rejected.
 * - Contradictory metadata is never promoted to verified.
 * - Arbitrary substrings containing 'VERIFIED' are rejected.
 */
export function ruleOutcome(run: GenerationRunResponse): RuleOutcomeInfo {
  if (!run.rule_id) {
    return {
      state: 'none',
      text: 'No rule linked',
      cls: 'rule-link-none',
      dotCls: '',
      link: null,
    };
  }

  const link = `/rules/${encodeURIComponent(run.rule_id)}`;
  const valStep = run.steps?.find((s) => s.stage_name === 'RULE_VALIDATED');

  // Must have a RULE_VALIDATED step that strictly belongs to this specific run
  if (!valStep || (valStep.generation_run_id && valStep.generation_run_id !== run.id)) {
    return {
      state: 'recorded',
      text: 'Rule recorded',
      cls: 'rule-link-recorded',
      dotCls: 'dot-recorded',
      link,
    };
  }

  const meta = (valStep.step_metadata || {}) as Record<string, unknown>;
  const cs = typeof meta.conformance_status === 'string' ? meta.conformance_status.trim().toUpperCase() : '';
  const ps = typeof meta.pysigma_ast_status === 'string' ? meta.pysigma_ast_status.trim().toUpperCase() : '';
  const parser = typeof meta.parser_status === 'string' ? meta.parser_status.trim().toUpperCase() : '';
  const sc = typeof meta.schema_status === 'string' ? meta.schema_status.trim().toUpperCase() : '';
  const pysigmaValid = meta.pysigma_valid;
  const schemaValid = meta.schema_valid;

  // Explicit failure or contradiction check
  const hasFailureMarker =
    valStep.status === 'FAILED' ||
    cs === 'FAIL' ||
    cs === 'CONFORMANCE_FAILED' ||
    ps === 'FAIL' ||
    ps === 'FAILED' ||
    parser === 'FAIL' ||
    parser === 'FAILED' ||
    sc === 'INVALID' ||
    sc === 'FAIL' ||
    pysigmaValid === false ||
    schemaValid === false;

  if (hasFailureMarker) {
    return {
      state: 'failed',
      text: 'Validation failed',
      cls: 'rule-link-failed',
      dotCls: 'dot-failed',
      link,
    };
  }

  // If stage status is not SUCCESS (e.g. SKIPPED, NOT_AVAILABLE, RUNNING), it cannot be verified
  if (valStep.status !== 'SUCCESS') {
    return {
      state: 'recorded',
      text: 'Rule recorded',
      cls: 'rule-link-recorded',
      dotCls: 'dot-recorded',
      link,
    };
  }

  // Authoritative pySigma success verification (exact match on authoritative fields, NO arbitrary substring)
  const hasExplicitPysigmaPass =
    ps === 'PASS' ||
    parser === 'PASS' ||
    pysigmaValid === true ||
    cs === 'CONFORMANCE_VERIFIED' ||
    cs === 'PASS';

  // Conformance also requires schema not to be contradictory
  const isSchemaOk = sc === '' || sc === 'PASS' || sc === 'VALID' || schemaValid === true;

  if (hasExplicitPysigmaPass && isSchemaOk) {
    return {
      state: 'verified',
      text: 'Rule validation verified',
      cls: 'rule-link-verified',
      dotCls: 'dot-verified',
      link,
    };
  }

  // If backend validation fields are missing, unverified, or only artifact paths exist:
  return {
    state: 'recorded',
    text: 'Rule recorded',
    cls: 'rule-link-recorded',
    dotCls: 'dot-recorded',
    link,
  };
}
