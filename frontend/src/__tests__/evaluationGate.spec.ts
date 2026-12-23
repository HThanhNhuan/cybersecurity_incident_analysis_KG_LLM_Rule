import { describe, it, expect, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';
import type { EvaluationRunResponse } from '@/types/evaluation';

function makeRouter() {
  const r = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { template: '<div>Home</div>' } },
      { path: '/evaluation', component: { template: '<div>Evaluation</div>' } },
      { path: '/dashboard', component: { template: '<div>Dashboard</div>' } },
    ],
  });
  r.push('/');
  return r;
}

const BASE_RULE = {
  id: 'rule-powershell-001',
  rule_id: 'sigma-powershell-001',
  title: 'Suspicious Encoded PowerShell Execution',
} as any;

describe('APP-4.4E / E3-B1: Phase 5 Ground-Truth Gate (evaluationGate.spec.ts)', () => {
  let router: ReturnType<typeof makeRouter>;

  beforeEach(async () => {
    router = makeRouter();
    await router.isReady();
  });

  // 1. Valid labeled evaluation with complete counts and metadata
  it('1. exposes Precision, Recall, F1, and FPR when all eligibility criteria are satisfied', () => {
    const validEvaluation: EvaluationRunResponse = {
      id: 'eval-valid-001',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 20,
      fp: 2,
      tn: 180,
      fn: 0,
      precision: 0.909,
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.011,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [validEvaluation],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION COMPLETED');
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('90.9%');
    expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('100.0%');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('95.2%');
    expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('1.1%');
    expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="eval-benchmark-type"]').text()).toBe('CONTROLLED_PROCEDURE_DERIVED');
    expect(wrapper.find('[data-testid="eval-ground-truth-status"]').text()).toBe('AVAILABLE');
    expect(wrapper.find('[data-testid="eval-leakage-status"]').text()).toBe('CLEAN');
  });

  // 2. Ground truth unavailable despite completed execution
  it('2. suppresses metrics and marks ground truth unavailable when ground_truth_status is GROUND_TRUTH_UNAVAILABLE', () => {
    const evaluationNoGt: EvaluationRunResponse = {
      id: 'eval-no-gt-002',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: null,
      fp: null,
      tn: null,
      fn: null,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evaluationNoGt],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('GROUND TRUTH UNAVAILABLE');
    expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.text()).toContain('Ground truth unavailable');
  });

  // 3. Missing ground-truth status
  it('3. withholds metrics when ground_truth_status is null or unrecorded', () => {
    const evalMissingGtStatus = {
      id: 'eval-missing-gt-003',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: undefined,
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalMissingGtStatus as any],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
  });

  // 4. Missing TP, FP, TN or FN
  it('4. displays INCOMPLETE EVALUATION COUNTS and suppresses metrics when any quadrant count is null', () => {
    const evalMissingCount: EvaluationRunResponse = {
      id: 'eval-missing-count-004',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: null,
      tn: 100,
      fn: 0,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalMissingCount],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('INCOMPLETE EVALUATION COUNTS');
    expect(wrapper.find('[data-testid="eval-counts-incomplete-alert"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('NOT_EVALUATED');
  });

  // 5. Partial or pending evaluation
  it('5. displays EVALUATION INCOMPLETE and withholds metrics when evaluation_status is PARTIALLY_EVALUATED or RUNNING', () => {
    const evalPartial: EvaluationRunResponse = {
      id: 'eval-partial-005',
      rule_id: BASE_RULE.id,
      evaluation_status: 'PARTIALLY_EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 5,
      fp: 1,
      tn: 50,
      fn: 0,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalPartial],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION INCOMPLETE');
    expect(wrapper.find('[data-testid="eval-incomplete-alert"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
  });

  // 6. Failed evaluation with persisted counts
  it('6. displays EVALUATION FAILED and suppresses metrics when execution failed, despite present counts', () => {
    const evalFailed: EvaluationRunResponse = {
      id: 'eval-failed-006',
      rule_id: BASE_RULE.id,
      evaluation_status: 'FAILED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 2,
      tn: 80,
      fn: 1,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalFailed],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION FAILED');
    expect(wrapper.find('[data-testid="eval-failed-alert"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
  });

  // 7. Missing benchmark type
  it('7. suppresses metrics when benchmark_type is not recorded', () => {
    const evalMissingBenchmark: EvaluationRunResponse = {
      id: 'eval-no-btype-007',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: '' as any,
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.909,
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.01,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalMissingBenchmark],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
  });

  // 8. Missing leakage status
  it('8. suppresses metrics when leakage_status is not recorded', () => {
    const evalMissingLeakage: EvaluationRunResponse = {
      id: 'eval-no-leakage-008',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: '' as any,
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.909,
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.01,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalMissingLeakage],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
  });

  // 9. Valid zero numerator with positive denominator
  it('9. calculates valid 0.0% when TP=0 and denominators are positive', () => {
    const evalZeroNumerator: EvaluationRunResponse = {
      id: 'eval-zero-num-009',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 0,
      fp: 2,
      tn: 100,
      fn: 3,
      precision: 0.0,
      recall: 0.0,
      f1_score: 0.0,
      false_positive_rate: 0.0196,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalZeroNumerator],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('0.0%');
    expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('0.0%');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('0.0%');
    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION COMPLETED');
  });

  // 10. Zero denominators resulting in N/A
  it('10. renders N/A (never 0%) when denominators are zero', () => {
    const evalZeroDenom: EvaluationRunResponse = {
      id: 'eval-zero-denom-010',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 0,
      fp: 0,
      tn: 0,
      fn: 0,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalZeroDenom],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('N/A');
    expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('N/A');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('N/A');
    expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('N/A');
    expect(wrapper.find('[data-testid="metric-precision"]').text()).not.toBe('0.0%');
  });

  // 11. Unlabeled match counts never generating metrics
  it('11. does not promote unlabeled match counts to confusion matrix counts or rates', () => {
    const unlabeledRecord = {
      id: 'eval-unlabeled-011',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      match_count: 42,
      tp: null,
      fp: null,
      tn: null,
      fn: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [unlabeledRecord as any],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
    expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('NOT_EVALUATED');
  });

  // 12. Contradictory persisted metric values
  it('12. surfaces discrepancy warning and preserves authoritative recorded metric when count recalculation diverges', () => {
    const evalContradiction: EvaluationRunResponse = {
      id: 'eval-contra-012',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.50, // Count recalculation yields 10 / 11 = 0.909
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.01,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalContradiction],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metrics-contradiction-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('50.0%');
  });

  // 13. Missing dataset name
  it('13. displays DATASET_NOT_RECORDED when dataset identity is absent or blank', () => {
    const evalNoDataset: EvaluationRunResponse = {
      id: 'eval-no-ds-013',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.909,
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.01,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalNoDataset],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="eval-dataset-name"]').text()).toBe('DATASET_NOT_RECORDED');
  });

  // 14. Rule ID mismatch
  it('14. isolates evaluations strictly by rule ID and ignores evaluations for other rules', () => {
    const evalOtherRule: EvaluationRunResponse = {
      id: 'eval-mismatch-014',
      rule_id: 'rule-other-999',
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.909,
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.01,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalOtherRule],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="rule-unevaluated-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('NO EVALUATION RECORDED');
  });

  // 15. Unsorted evaluation history
  it('15. selects the latest applicable evaluation using evaluated_at timestamp regardless of array order', () => {
    const olderEval: EvaluationRunResponse = {
      id: 'eval-older-015',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 5,
      fp: 5,
      tn: 50,
      fn: 5,
      precision: 0.50,
      recall: 0.50,
      f1_score: 0.50,
      false_positive_rate: 0.09,
      evidence_card_json: null,
      evaluated_at: '2026-11-10T10:00:00Z',
    };

    const newerEval: EvaluationRunResponse = {
      id: 'eval-newer-015',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 20,
      fp: 0,
      tn: 100,
      fn: 0,
      precision: 1.0,
      recall: 1.0,
      f1_score: 1.0,
      false_positive_rate: 0.0,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T15:00:00Z',
    };

    // Pass older first, then newer
    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [olderEval, newerEval],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    // Expect newer evaluation to be selected
    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('100.0%');
    expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('100.0%');
  });

  // 16. Invalid or missing timestamps
  it('16. handles invalid or missing timestamps conservatively without throwing errors', () => {
    const evalInvalidDate = {
      id: 'eval-invalid-date-016',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 0,
      tn: 100,
      fn: 0,
      precision: 1.0,
      recall: 1.0,
      f1_score: 1.0,
      false_positive_rate: 0.0,
      evaluated_at: 'not-a-valid-date-string',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalInvalidDate as any],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('100.0%');
  });

  // 17. No false production-readiness or leakage-free claims
  it('17. text scan confirms absence of prohibited unverified claims', () => {
    const evalClean: EvaluationRunResponse = {
      id: 'eval-claim-scan-017',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.909,
      recall: 1.0,
      f1_score: 0.952,
      false_positive_rate: 0.01,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T14:30:00Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [evalClean],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });

    const renderedText = wrapper.text();
    expect(renderedText).not.toContain('No data leakage occurred.');
    expect(renderedText).not.toContain('Incident-to-Detection lifecycle complete');
    expect(renderedText).not.toContain('Rule successfully detects attacks');
    expect(renderedText).not.toContain('Authoritative Scientific Alignment');
    expect(renderedText).not.toContain('Sysmon EventID 1 process creation events');
    expect(renderedText).not.toContain('empirical detection efficacy');
  });

  // 18. Evaluation display states remain distinct
  it('18. verifies distinct rendering for all required evaluation display states', () => {
    // A: NO_EVALUATION_RECORDED
    const wrapNoEval = mount(Phase5Evaluation, {
      props: { rule: BASE_RULE, evaluations: [], evaluationsLoading: false },
      global: { plugins: [router] },
    });
    expect(wrapNoEval.find('[data-testid="p5-status-badge"]').text()).toBe('NO EVALUATION RECORDED');

    // B: EVALUATION_FAILED
    const wrapFailed = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [{
          id: 'e-fail', rule_id: BASE_RULE.id, evaluation_status: 'FAILED', tp: 0, fp: 0, tn: 0, fn: 0
        } as any],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });
    expect(wrapFailed.find('[data-testid="p5-status-badge"]').text()).toBe('EVALUATION FAILED');

    // C: EVALUATION_INCOMPLETE
    const wrapIncomplete = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [{
          id: 'e-inc', rule_id: BASE_RULE.id, evaluation_status: 'PARTIALLY_EVALUATED', tp: 0, fp: 0, tn: 0, fn: 0
        } as any],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });
    expect(wrapIncomplete.find('[data-testid="p5-status-badge"]').text()).toBe('EVALUATION INCOMPLETE');

    // D: INCOMPLETE_EVALUATION_COUNTS
    const wrapMissingCounts = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [{
          id: 'e-counts', rule_id: BASE_RULE.id, evaluation_status: 'EVALUATED', tp: 10, fp: null, tn: 100, fn: 0
        } as any],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });
    expect(wrapMissingCounts.find('[data-testid="p5-status-badge"]').text()).toBe('INCOMPLETE EVALUATION COUNTS');

    // E: EVALUATION_COMPLETED
    const wrapCompleted = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [{
          id: 'e-comp',
          rule_id: BASE_RULE.id,
          evaluation_status: 'EVALUATED',
          ground_truth_status: 'AVAILABLE',
          benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
          leakage_status: 'CLEAN',
          tp: 10,
          fp: 1,
          tn: 100,
          fn: 0,
          precision: 0.909,
          recall: 1.0,
          f1_score: 0.952,
          false_positive_rate: 0.01,
          evaluated_at: '2026-11-15T12:00:00Z',
        }],
        evaluationsLoading: false,
      },
      global: { plugins: [router] },
    });
    expect(wrapCompleted.find('[data-testid="p5-status-badge"]').text()).toBe('EVALUATION COMPLETED');

    // F: DATASET_NOT_RECORDED
    expect(wrapCompleted.find('[data-testid="eval-dataset-name"]').text()).toBe('DATASET_NOT_RECORDED');
  });

  // =========================================================================
  // APP-4.4E / E3-B1.1 Acceptance Hardening Regression Tests
  // =========================================================================
  describe('E3-B1.1 Acceptance Hardening', () => {
    it('rejects fractional counts via Number.isSafeInteger() and suppresses metrics', () => {
      const evalFractional = {
        id: 'eval-frac-01',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: 10.5,
        fp: 1,
        tn: 100,
        fn: 0,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalFractional as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toBe('INCOMPLETE EVALUATION COUNTS');
      expect(wrapper.find('[data-testid="eval-counts-incomplete-alert"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
    });

    it('rejects Infinity and -Infinity counts and suppresses metrics', () => {
      const evalInfinity = {
        id: 'eval-inf-02',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: 10,
        fp: Infinity,
        tn: 100,
        fn: 0,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalInfinity as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toBe('INCOMPLETE EVALUATION COUNTS');
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
    });

    it('rejects NaN counts and suppresses metrics', () => {
      const evalNaN = {
        id: 'eval-nan-03',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: 10,
        fp: 1,
        tn: NaN,
        fn: 0,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalNaN as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toBe('INCOMPLETE EVALUATION COUNTS');
      expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('NOT_EVALUATED');
    });

    it('rejects negative counts and suppresses metrics', () => {
      const evalNegative = {
        id: 'eval-neg-04',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: 10,
        fp: 1,
        tn: 100,
        fn: -1,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalNegative as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toBe('INCOMPLETE EVALUATION COUNTS');
      expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('NOT_EVALUATED');
    });

    it('ensures GROUND_TRUTH_UNAVAILABLE badge and lifecycle are not overshadowed by missing counts when execution status is valid', () => {
      const evalGtUnavailable = {
        id: 'eval-gt-unavail-05',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: null,
        fp: null,
        tn: null,
        fn: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalGtUnavailable as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Priority check: must show GROUND TRUTH UNAVAILABLE, NOT INCOMPLETE EVALUATION COUNTS
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toBe('GROUND TRUTH UNAVAILABLE');
      // Lifecycle text is exactly Ground truth unavailable — evaluation metrics not available
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).toBe(
        'Ground truth unavailable — evaluation metrics not available'
      );
      // Lifecycle text does not include Lifecycle pending — incomplete evaluation evidence
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).not.toContain(
        'Lifecycle pending — incomplete evaluation evidence'
      );
      // No incomplete-counts alert
      expect(wrapper.find('[data-testid="eval-counts-incomplete-alert"]').exists()).toBe(false);
      // All four metric cards display NOT_EVALUATED
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(true);
    });

    it('ensures labeled EVALUATED record with genuinely missing counts still reports INCOMPLETE EVALUATION COUNTS and pending lifecycle', () => {
      const evalMissingCounts = {
        id: 'eval-missing-counts-09',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: null,
        fp: null,
        tn: null,
        fn: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalMissingCounts as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toBe('INCOMPLETE EVALUATION COUNTS');
      expect(wrapper.find('[data-testid="eval-counts-incomplete-alert"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).toBe(
        'Lifecycle pending — incomplete evaluation evidence'
      );
    });

    it('ensures failed and partial execution statuses take priority over ground truth unavailable', () => {
      const evalFailedWithGtUnavail = {
        id: 'eval-failed-gt-unavail-10',
        rule_id: BASE_RULE.id,
        evaluation_status: 'FAILED',
        ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: null,
        fp: null,
        tn: null,
        fn: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapperFailed = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalFailedWithGtUnavail as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapperFailed.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION FAILED');
      expect(wrapperFailed.find('[data-testid="lifecycle-status-text"]').text()).toContain(
        'Lifecycle halted — evaluation run failed'
      );

      const evalPartialWithGtUnavail = {
        id: 'eval-partial-gt-unavail-11',
        rule_id: BASE_RULE.id,
        evaluation_status: 'PARTIALLY_EVALUATED',
        ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: null,
        fp: null,
        tn: null,
        fn: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapperPartial = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalPartialWithGtUnavail as any],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapperPartial.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION INCOMPLETE');
      expect(wrapperPartial.find('[data-testid="lifecycle-status-text"]').text()).toContain(
        'Lifecycle in progress — evaluation incomplete'
      );
    });

    it('renders LEAKAGE_CONFIRMED banner and identifies compromised evaluation', () => {
      const evalConfirmedLeakage: EvaluationRunResponse = {
        id: 'eval-leak-conf-06',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'LEAKAGE_CONFIRMED',
        tp: 10,
        fp: 1,
        tn: 100,
        fn: 0,
        precision: 0.909,
        recall: 1.0,
        f1_score: 0.952,
        false_positive_rate: 0.01,
        evidence_card_json: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalConfirmedLeakage],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      const banner = wrapper.find('[data-testid="leakage-status-banner"]');
      expect(banner.exists()).toBe(true);
      expect(banner.text()).toContain('Data Leakage Confirmed');
      expect(banner.text()).toContain('compromised evaluation');
      expect(wrapper.find('[data-testid="eval-leakage-status"]').text()).toBe('LEAKAGE_CONFIRMED');
    });

    it('renders UNRESOLVED leakage banner and identifies diagnostic evidence only', () => {
      const evalUnresolvedLeakage: EvaluationRunResponse = {
        id: 'eval-leak-unres-07',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'UNRESOLVED',
        tp: 10,
        fp: 1,
        tn: 100,
        fn: 0,
        precision: 0.909,
        recall: 1.0,
        f1_score: 0.952,
        false_positive_rate: 0.01,
        evidence_card_json: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalUnresolvedLeakage],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      const banner = wrapper.find('[data-testid="leakage-status-banner"]');
      expect(banner.exists()).toBe(true);
      expect(banner.text()).toContain('Leakage Status Unresolved');
      expect(banner.text()).toContain('diagnostic evidence only');
      expect(wrapper.find('[data-testid="eval-leakage-status"]').text()).toBe('UNRESOLVED');
    });

    it('identifies CLEAN leakage status as valid benchmark evidence with no warning banner', () => {
      const evalCleanLeakage: EvaluationRunResponse = {
        id: 'eval-leak-clean-08',
        rule_id: BASE_RULE.id,
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
        leakage_status: 'CLEAN',
        tp: 10,
        fp: 1,
        tn: 100,
        fn: 0,
        precision: 0.909,
        recall: 1.0,
        f1_score: 0.952,
        false_positive_rate: 0.01,
        evidence_card_json: null,
        evaluated_at: '2026-11-15T12:00:00Z',
      };

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [evalCleanLeakage],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="leakage-status-banner"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="eval-leakage-status"]').text()).toBe('CLEAN');
    });
  });
});
