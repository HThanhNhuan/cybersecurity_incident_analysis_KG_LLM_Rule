import { describe, it, expect } from 'vitest';
import { ruleOutcome } from '@/utils/ruleValidation';
import type { GenerationRunResponse } from '@/types/generation';
import { FIX_A, runRecord } from './helpers/lineageFixtures';

describe('Strict pySigma Rule Validation Verification (APP-4.3 Batch 1A)', () => {
  const base = runRecord(FIX_A);

  it('State 4: Unlinked run evaluates to "No rule linked" with null link and no dot', () => {
    const run: GenerationRunResponse = {
      ...base,
      rule_id: null,
    };
    const outcome = ruleOutcome(run);
    expect(outcome.state).toBe('none');
    expect(outcome.text).toBe('No rule linked');
    expect(outcome.cls).toBe('rule-link-none');
    expect(outcome.dotCls).toBe('');
    expect(outcome.link).toBeNull();
  });

  it('State 2: Validated run with explicit pySigma PASS fields evaluates to "Rule validation verified"', () => {
    // 2a. parser_status === 'PASS' & conformance_status === 'CONFORMANCE_VERIFIED'
    const verifiedRun1: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-ver-1',
      steps: [
        {
          id: 's11-1',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 150,
          source_artifact_path: 'outputs/validation.json',
          source_artifact_sha256: 'sha-val-1',
          step_metadata: {
            conformance_status: 'CONFORMANCE_VERIFIED',
            parser_status: 'PASS',
            schema_status: 'PASS',
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o1 = ruleOutcome(verifiedRun1);
    expect(o1.state).toBe('verified');
    expect(o1.text).toBe('Rule validation verified');
    expect(o1.cls).toBe('rule-link-verified');
    expect(o1.dotCls).toBe('dot-verified');
    expect(o1.link).toBe('/rules/rule-ver-1');

    // 2b. pysigma_ast_status === 'PASS'
    const verifiedRun2: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-ver-2',
      steps: [
        {
          id: 's11-2',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 150,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            pysigma_ast_status: 'PASS',
            schema_status: 'VALID',
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o2 = ruleOutcome(verifiedRun2);
    expect(o2.state).toBe('verified');
    expect(o2.dotCls).toBe('dot-verified');

    // 2c. pysigma_valid === true
    const verifiedRun3: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-ver-3',
      steps: [
        {
          id: 's11-3',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 120,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            pysigma_valid: true,
            schema_valid: true,
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o3 = ruleOutcome(verifiedRun3);
    expect(o3.state).toBe('verified');
    expect(o3.dotCls).toBe('dot-verified');
  });

  // -----------------------------------------------------------------------------
  // TASK 1 REQUIRED NEGATIVE TESTS
  // -----------------------------------------------------------------------------

  it('NEGATIVE TEST 1: Successful step with missing pySigma status evaluates to "Rule recorded", NEVER verified', () => {
    const run: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-rec-no-status',
      steps: [
        {
          id: 's11-no-status',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 50,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {}, // Empty metadata: no explicit pySigma PASS
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o = ruleOutcome(run);
    expect(o.state).toBe('recorded');
    expect(o.text).toBe('Rule recorded');
    expect(o.cls).toBe('rule-link-recorded');
    expect(o.dotCls).toBe('dot-recorded');
    expect(o.dotCls).not.toContain('dot-verified');
  });

  it('NEGATIVE TEST 2: Artifact-path-only record evaluates to "Rule recorded", NOT validation success', () => {
    // Artifact existence is NOT validation success
    const run: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-artifact-only',
      steps: [
        {
          id: 's11-artifact-only',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'IMPORTED_FROZEN',
          duration_ms: 10,
          source_artifact_path: 'outputs/rule_validation/cases/case_01/external_validation.json',
          source_artifact_sha256: 'c3ceecefa0e9ec8e46451277f2a100d50a3fda0d424efb59a48e9fdb6b7af9ff',
          step_metadata: {
            source: 'AUTHORITATIVE_FROZEN_ARTIFACT',
            source_artifact: 'outputs/rule_validation/cases/case_01/external_validation.json',
            // Notice: no explicit parser_status: 'PASS' or pysigma_ast_status: 'PASS'
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o = ruleOutcome(run);
    expect(o.state).toBe('recorded');
    expect(o.text).toBe('Rule recorded');
    expect(o.dotCls).toBe('dot-recorded');
    expect(o.dotCls).not.toBe('dot-verified');
  });

  it('NEGATIVE TEST 3: Contradictory metadata evaluates to "Validation failed", never promoted to verified', () => {
    // 3a. Stage says SUCCESS, but pySigma AST status says FAIL
    const run1: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-contra-1',
      steps: [
        {
          id: 's11-c1',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 100,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            conformance_status: 'CONFORMANCE_VERIFIED', // Contradictory!
            pysigma_ast_status: 'FAIL',
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o1 = ruleOutcome(run1);
    expect(o1.state).toBe('failed');
    expect(o1.text).toBe('Validation failed');
    expect(o1.cls).toBe('rule-link-failed');
    expect(o1.dotCls).toBe('dot-failed');

    // 3b. Stage says SUCCESS, parser_status PASS, but schema_status INVALID
    const run2: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-contra-2',
      steps: [
        {
          id: 's11-c2',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 100,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            parser_status: 'PASS',
            schema_status: 'INVALID', // Contradictory!
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o2 = ruleOutcome(run2);
    expect(o2.state).toBe('failed');
    expect(o2.text).toBe('Validation failed');
    expect(o2.dotCls).toBe('dot-failed');
  });

  it('NEGATIVE TEST 4: Mismatched run IDs are rejected and evaluate to "Rule recorded"', () => {
    const run: GenerationRunResponse = {
      ...base,
      id: 'correct-run-id-1234',
      rule_id: 'rule-mismatch-id',
      steps: [
        {
          id: 's11-mismatch',
          generation_run_id: 'wrong-run-id-9999', // Mismatched!
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 100,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            pysigma_ast_status: 'PASS',
            conformance_status: 'CONFORMANCE_VERIFIED',
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o = ruleOutcome(run);
    expect(o.state).toBe('recorded');
    expect(o.text).toBe('Rule recorded');
    expect(o.dotCls).toBe('dot-recorded');
    expect(o.dotCls).not.toBe('dot-verified');
  });

  it('NEGATIVE TEST 5: Arbitrary strings containing "VERIFIED" are rejected', () => {
    const run: GenerationRunResponse = {
      ...base,
      rule_id: 'rule-pseudo-verified',
      steps: [
        {
          id: 's11-pseudo',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 100,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            conformance_status: 'UNVERIFIED_OR_PARTIALLY_VERIFIED', // Arbitrary string containing VERIFIED
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o = ruleOutcome(run);
    expect(o.state).toBe('recorded');
    expect(o.text).toBe('Rule recorded');
    expect(o.dotCls).toBe('dot-recorded');
    expect(o.dotCls).not.toBe('dot-verified');
  });

  it('NEGATIVE TEST 6: Skipped step with completed run is NEVER marked verified', () => {
    const run: GenerationRunResponse = {
      ...base,
      status: 'COMPLETED',
      rule_id: 'rule-skipped-validation',
      steps: [
        {
          id: 's11-skip',
          generation_run_id: base.id,
          stage_name: 'RULE_VALIDATED',
          step_order: 11,
          status: 'SKIPPED',
          execution_mode: 'SKIPPED',
          duration_ms: null,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            skipped_due_to: 'LLM_DRAFT_FAILED',
          },
          created_at: '2026-11-05T12:00:04Z',
        },
      ],
    };
    const o = ruleOutcome(run);
    expect(o.state).toBe('recorded');
    expect(o.text).toBe('Rule recorded');
    expect(o.dotCls).toBe('dot-recorded');
    expect(o.dotCls).not.toBe('dot-verified');
  });
});
