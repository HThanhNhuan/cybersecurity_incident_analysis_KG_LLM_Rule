import { describe, it, expect, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';
import TabReplayExecution from '@/components/evaluation/TabReplayExecution.vue';
import TabEvaluationScorecard from '@/components/evaluation/TabEvaluationScorecard.vue';
import TabBehavioralRobustness from '@/components/evaluation/TabBehavioralRobustness.vue';
import TabMethodologyLimitations from '@/components/evaluation/TabMethodologyLimitations.vue';
import CapabilityAuditDrawer from '@/components/evaluation/CapabilityAuditDrawer.vue';
import { deriveReplayNonMatches, validateRawMatches } from '@/utils/replayAccounting';
import { evaluateGroundTruthGate } from '@/utils/evaluationGate';
import type { EvaluationRunResponse } from '@/types/evaluation';
import type { ReplayRunResponse } from '@/types/replay';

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
  id: 'rule-test-001',
  rule_id: 'sigma-test-001',
  title: 'Suspicious Encoded PowerShell Execution',
  authoritative_case_id: 'case_01_powershell_encoded',
} as any;

describe('AW-07 Production Evaluation Workbench (aw07ProductionWorkbench.spec.ts)', () => {
  let router: ReturnType<typeof makeRouter>;

  beforeEach(async () => {
    router = makeRouter();
    await router.isReady();
  });

  // -------------------------------------------------------------
  // Production Helper B3: deriveReplayNonMatches
  // -------------------------------------------------------------
  describe('B3 Production Helper: deriveReplayNonMatches', () => {
    it('derives safe non-matches for valid PASS replay', () => {
      const res = deriveReplayNonMatches({
        events_evaluated: 5000,
        match_count: 17,
        execution_error_count: 0,
        replay_status: 'PASS',
      } as any);
      expect(res).toBe(4983);
    });

    it('derives non-matches for valid NO_MATCH replay (all non-matches)', () => {
      const res = deriveReplayNonMatches({
        events_evaluated: 200,
        match_count: 0,
        execution_error_count: 0,
        replay_status: 'NO_MATCH',
      } as any);
      expect(res).toBe(200);
    });

    it('returns null on execution_error_count > 0', () => {
      const res = deriveReplayNonMatches({
        events_evaluated: 5000,
        match_count: 17,
        execution_error_count: 1,
        replay_status: 'PASS',
      } as any);
      expect(res).toBeNull();
    });

    it('returns null on TOOL_ERROR or unknown replay_status', () => {
      expect(deriveReplayNonMatches({
        events_evaluated: 5000,
        match_count: 0,
        execution_error_count: 0,
        replay_status: 'TOOL_ERROR',
      } as any)).toBeNull();

      expect(deriveReplayNonMatches({
        events_evaluated: 5000,
        match_count: 0,
        execution_error_count: 0,
        replay_status: 'UNKNOWN_STATUS',
      } as any)).toBeNull();
    });

    it('returns null on contradictory counts (match_count > events_evaluated)', () => {
      const res = deriveReplayNonMatches({
        events_evaluated: 10,
        match_count: 20,
        execution_error_count: 0,
        replay_status: 'PASS',
      } as any);
      expect(res).toBeNull();
    });

    it('returns null on non-safe integers, fractional, negative, NaN or Infinity', () => {
      expect(deriveReplayNonMatches({ events_evaluated: 10.5, match_count: 2, execution_error_count: 0, replay_status: 'PASS' } as any)).toBeNull();
      expect(deriveReplayNonMatches({ events_evaluated: -10, match_count: 2, execution_error_count: 0, replay_status: 'PASS' } as any)).toBeNull();
      expect(deriveReplayNonMatches({ events_evaluated: NaN, match_count: 2, execution_error_count: 0, replay_status: 'PASS' } as any)).toBeNull();
      expect(deriveReplayNonMatches({ events_evaluated: Infinity, match_count: 2, execution_error_count: 0, replay_status: 'PASS' } as any)).toBeNull();
      expect(deriveReplayNonMatches(null)).toBeNull();
    });
  });

  // -------------------------------------------------------------
  // Production Helper B2: validateRawMatches
  // -------------------------------------------------------------
  describe('B2 Production Helper: validateRawMatches', () => {
    it('identifies RECORDED state on valid array', () => {
      const raw = [
        {
          event_id: 'evt-01',
          timestamp: '2026-11-05T15:00:00Z',
          matched_predicates: ['sel_a', 'sel_b'],
          selected_field_values: { CommandLine: 'powershell.exe -enc' },
          notice: 'Provisional alert',
        },
      ];
      const res = validateRawMatches(raw);
      expect(res.state).toBe('RECORDED');
      expect(res.matches.length).toBe(1);
      expect(res.matches[0].predicate_state).toBe('RECORDED');
      expect(res.matches[0].matched_predicates).toEqual(['sel_a', 'sel_b']);
    });

    it('distinguishes RECORDED_EMPTY for explicit empty array', () => {
      const res = validateRawMatches([]);
      expect(res.state).toBe('RECORDED_EMPTY');
      expect(res.matches.length).toBe(0);
    });

    it('distinguishes NOT_RECORDED for null or undefined', () => {
      expect(validateRawMatches(null).state).toBe('NOT_RECORDED');
      expect(validateRawMatches(undefined).state).toBe('NOT_RECORDED');
    });

    it('distinguishes MALFORMED for non-array types or invalid entries', () => {
      expect(validateRawMatches('invalid').state).toBe('MALFORMED');
      expect(validateRawMatches(12345).state).toBe('MALFORMED');
      expect(validateRawMatches([null]).state).toBe('MALFORMED');
      expect(validateRawMatches(['primitive_item']).state).toBe('MALFORMED');
    });

    it('distinguishes missing matched_predicates from explicitly empty matched_predicates', () => {
      const missingPreds = [{ event_id: '1' }];
      const emptyPreds = [{ event_id: '2', matched_predicates: [] }];

      const resMissing = validateRawMatches(missingPreds);
      expect(resMissing.matches[0].predicate_state).toBe('NOT_RECORDED');
      expect(resMissing.matches[0].matched_predicates).toBeNull();

      const resEmpty = validateRawMatches(emptyPreds);
      expect(resEmpty.matches[0].predicate_state).toBe('RECORDED_EMPTY');
      expect(resEmpty.matches[0].matched_predicates).toEqual([]);
    });
  });

  // -------------------------------------------------------------
  // Production Helper B4: evaluateGroundTruthGate
  // -------------------------------------------------------------
  describe('B4 Production Helper: evaluateGroundTruthGate', () => {
    it('approves complete EVALUATED and AVAILABLE benchmark run', () => {
      const res = evaluateGroundTruthGate({
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED_BENCHMARK',
        leakage_status: 'CLEAN',
        tp: 10,
        fp: 1,
        tn: 100,
        fn: 0,
        precision: 0.909,
        recall: 1.0,
      });
      expect(res.isEligible).toBe(true);
      expect(res.ineligibilityReason).toBeNull();
      expect(res.precision.value).toBeCloseTo(0.909, 2);
      expect(res.recall.value).toBe(1.0);
    });

    it('withholds on PARTIALLY_EVALUATED status', () => {
      const res = evaluateGroundTruthGate({
        evaluation_status: 'PARTIALLY_EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED',
        leakage_status: 'CLEAN',
        tp: 10, fp: 1, tn: 100, fn: 0,
      });
      expect(res.isEligible).toBe(false);
      expect(res.ineligibilityReason).toContain('PARTIALLY_EVALUATED');
    });

    it('detects contradiction between independent evaluated total and confusion matrix sum', () => {
      const res = evaluateGroundTruthGate({
        evaluation_status: 'EVALUATED',
        ground_truth_status: 'AVAILABLE',
        benchmark_type: 'CONTROLLED',
        leakage_status: 'CLEAN',
        tp: 10, fp: 0, tn: 10, fn: 0, // matrix sum = 20
      }, 500); // independent = 500
      expect(res.hasCountContradiction).toBe(true);
      expect(res.contradictionReason).toContain('contradicts confusion matrix sum');
    });
  });

  // -------------------------------------------------------------
  // Workbench Component Tests (Tabs & Interactions)
  // -------------------------------------------------------------
  it('1. renders 4-tab navigation pill bar and defaults to Tab B scorecard', () => {
    const validEval: EvaluationRunResponse = {
      id: 'eval-001',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 3,
      fp: 0,
      tn: 3,
      fn: 0,
      precision: 1.0,
      recall: 1.0,
      f1_score: 1.0,
      false_positive_rate: 0.0,
      evidence_card_json: null,
      evaluated_at: '2026-11-05T15:31:19Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [validEval],
        replays: [],
        evaluationsLoading: false,
        replaysLoading: false,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="tab-btn-replay"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="tab-btn-scorecard"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="tab-btn-robustness"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="tab-btn-methodology"]').exists()).toBe(true);

    // Tab B is active by default
    expect(wrapper.find('[data-testid="tab-evaluation-scorecard"]').exists()).toBe(true);
  });

  it('2. switches to Tab A Telemetry Replay and renders non-match accounting and raw matches', async () => {
    const replaySample: ReplayRunResponse = {
      id: 'replay-001',
      rule_id: BASE_RULE.id,
      replay_status: 'PASS',
      telemetry_source: 'deviceprocessevents.jsonl',
      events_evaluated: 5000,
      match_count: 17,
      execution_error_count: 0,
      raw_matches: [
        {
          event_id: 'evt-01',
          timestamp: '2026-11-05T15:00:00Z',
          matched_predicates: ['sel_cmd', 'sel_flag'],
          selected_field_values: { CommandLine: 'powershell.exe -enc AAAA' },
          notice: 'Provisional alert',
        },
      ],
      executed_at: '2026-11-05T15:31:19Z',
    };

    const wrapper = mount(Phase5Evaluation, {
      props: {
        rule: BASE_RULE,
        evaluations: [],
        replays: [replaySample],
        evaluationsLoading: false,
        replaysLoading: false,
      },
      global: { plugins: [router] },
    });

    // Switch to Tab A
    await wrapper.find('[data-testid="tab-btn-replay"]').trigger('click');

    expect(wrapper.find('[data-testid="tab-replay-execution"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="replay-events-evaluated"]').text()).toBe('5,000');
    expect(wrapper.find('[data-testid="replay-matches-detected"]').text()).toBe('17');
    // Non-matches derived via strict binary partition: 5000 - 17 = 4,983
    expect(wrapper.find('[data-testid="replay-non-matches"]').text()).toBe('4,983');
    expect(wrapper.find('[data-testid="replay-execution-errors"]').text()).toBe('0');
    expect(wrapper.find('[data-testid="raw-matches-state"]').text()).toContain('1 Records');
  });

  it('3. enforces NOT_RECORDED non-matches when execution_error_count > 0 or status is TOOL_ERROR (B1/B3)', async () => {
    const erroredReplay: ReplayRunResponse = {
      id: 'replay-err-001',
      rule_id: BASE_RULE.id,
      replay_status: 'TOOL_ERROR',
      telemetry_source: 'devicenetworkevents.jsonl',
      events_evaluated: 0,
      match_count: 0,
      execution_error_count: 1,
      raw_matches: [],
      executed_at: '2026-11-06T06:19:58Z',
    };

    const wrapper = mount(TabReplayExecution, {
      props: {
        replays: [erroredReplay],
        loading: false,
        rule: BASE_RULE,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="replay-non-matches"]').text()).toBe('NOT_RECORDED');
    // B1: Neutral TOOL_ERROR diagnostic without unsupported missing-telemetry inference
    expect(wrapper.text()).toContain('Replay Tool Error');
    expect(wrapper.text()).toContain('Root execution cause is NOT_RECORDED');
    expect(wrapper.find('[data-testid="raw-matches-state"]').text()).toContain('0 Records (RECORDED_EMPTY)');
  });

  it('4. displays neutral TOOL_ERROR diagnostic without guessing file absence (B1 Directive)', async () => {
    const missingTelemetryReplay: ReplayRunResponse = {
      id: 'replay-missing-001',
      rule_id: BASE_RULE.id,
      replay_status: 'TOOL_ERROR',
      telemetry_source: 'devicenetworkevents.jsonl',
      events_evaluated: 0,
      match_count: 0,
      execution_error_count: 0,
      raw_matches: null as any,
      executed_at: '2026-11-05T15:31:19Z',
    };

    const wrapper = mount(TabReplayExecution, {
      props: {
        replays: [missingTelemetryReplay],
        loading: false,
        rule: BASE_RULE,
      },
      global: { plugins: [router] },
    });

    expect(wrapper.find('[data-testid="replay-non-matches"]').text()).toBe('NOT_RECORDED');
    // B1: Must not infer missing file without authoritative evidence
    expect(wrapper.text()).not.toContain('Telemetry dataset is absent from repository');
    expect(wrapper.text()).toContain('Replay Tool Error');
    expect(wrapper.find('[data-testid="raw-matches-state"]').text()).toBe('NOT_RECORDED');
  });

  it('5. enforces Ground-Truth Gate in Tab C Behavioral Robustness (B4 Directive)', async () => {
    const ungroundedEval = {
      id: 'eval-card-001',
      rule_id: BASE_RULE.id,
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
      benchmark_type: 'CONTROLLED',
      leakage_status: 'CLEAN',
      evidence_card_json: {
        baseline_summary: {
          BASELINE_A_MINIMAL_IOC: { precision: 0.95, recall: 0.80, f1_score: 0.87 },
        },
      },
    };

    const wrapper = mount(TabBehavioralRobustness, {
      props: {
        evaluation: ungroundedEval,
        rule: BASE_RULE,
      },
    });

    expect(wrapper.find('[data-testid="robustness-gate-notice"]').exists()).toBe(true);
    // Metrics must be withheld when GT is unavailable
    expect(wrapper.text()).toContain('WITHHELD (GT_GATE)');
  });

  it('6. toggles capability audit drawer and presents accurate Boolean NOT boundary (B5 Directive)', async () => {
    const wrapper = mount(TabMethodologyLimitations, {
      props: {
        evaluation: null,
        rule: BASE_RULE,
      },
    });

    // Verify accurate Boolean NOT limitation description referencing strict XFAIL
    expect(wrapper.text()).toContain('Documented Frozen Boundary (Boolean NOT / Missing Telemetry Gap)');
    expect(wrapper.text()).toContain('test_not_missing_must_not_match');
    expect(wrapper.text()).toContain('strict XFAIL');

    // Test Drawer toggle
    const firstDrawer = wrapper.findComponent(CapabilityAuditDrawer);
    expect(firstDrawer.exists()).toBe(true);
    expect(firstDrawer.find('.drawer-body').exists()).toBe(false);

    await firstDrawer.find('.drawer-header').trigger('click');
    expect(firstDrawer.find('.drawer-body').exists()).toBe(true);
    expect(firstDrawer.text()).toContain('Tier 1: Implementation Source Reference');
    expect(firstDrawer.text()).toContain('Tier 2: Test Suite Evidence');
  });

  // -------------------------------------------------------------
  // MF-01 & MF-02: Scientific Micro-Fix Tests
  // -------------------------------------------------------------
  describe('MF-01 & MF-02: Canonical Ground-Truth Gate Hardening', () => {
    const baseValidEval: EvaluationRunResponse = {
      id: 'eval-mf01-001',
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
      evaluated_at: '2026-11-20T10:00:00Z',
    };

    it('MF-01: Contradictory matrix totals withhold all official metrics and preserve counts', () => {
      // Matrix sum = 20 + 2 + 180 + 0 = 202; independent total = 5000 (contradiction)
      const res = evaluateGroundTruthGate(baseValidEval, 5000);
      expect(res.hasCountContradiction).toBe(true);
      expect(res.isEligible).toBe(false);
      expect(res.ineligibilityReason).toContain('Independent evaluated events total (5000) contradicts confusion matrix sum (202)');

      // All official metric values must be withheld (null)
      expect(res.precision.value).toBeNull();
      expect(res.recall.value).toBeNull();
      expect(res.f1.value).toBeNull();
      expect(res.fpr.value).toBeNull();

      // Recorded counts and values preserved for diagnostic inspection
      expect(res.matrixSum).toBe(202);
      expect(res.independentEventsEvaluated).toBe(5000);
      expect(res.precision.recordedValue).toBe(0.909);
      expect(res.recall.recordedValue).toBe(1.0);
      expect(res.f1.recordedValue).toBe(0.952);
      expect(res.fpr.recordedValue).toBe(0.011);

      // F1 formula agrees with actual count-based implementation
      expect(res.f1.formula).toBe('2 * TP / (2 * TP + FP + FN)');
    });

    it('MF-01: Malformed independent totals are detected and withhold metrics', () => {
      // Negative independent total
      const resNeg = evaluateGroundTruthGate(baseValidEval, -1);
      expect(resNeg.hasCountContradiction).toBe(true);
      expect(resNeg.isEligible).toBe(false);
      expect(resNeg.contradictionReason).toContain('Malformed independent evaluated events total');

      // Non-integer
      const resFloat = evaluateGroundTruthGate(baseValidEval, 202.5);
      expect(resFloat.hasCountContradiction).toBe(true);
      expect(resFloat.isEligible).toBe(false);

      // Non-number type
      const resStr = evaluateGroundTruthGate(baseValidEval, "202" as any);
      expect(resStr.hasCountContradiction).toBe(true);
      expect(resStr.isEligible).toBe(false);
    });

    it('MF-01: Unsafe aggregate arithmetic in matrix sum is caught', () => {
      const unsafeEval = {
        ...baseValidEval,
        tp: Number.MAX_SAFE_INTEGER,
        fp: 10,
        tn: 10,
        fn: 10,
      };
      const res = evaluateGroundTruthGate(unsafeEval, null);
      expect(res.countsComplete).toBe(false);
      expect(res.isEligible).toBe(false);
      expect(res.ineligibilityReason).toContain('Unsafe arithmetic overflow');
    });

    it('MF-01: Malformed status values do not throw exceptions', () => {
      const malformedEval = {
        ...baseValidEval,
        evaluation_status: { invalid: true } as any,
        ground_truth_status: 12345 as any,
      };
      expect(() => evaluateGroundTruthGate(malformedEval, null)).not.toThrow();
      const res = evaluateGroundTruthGate(malformedEval, null);
      expect(res.isEligible).toBe(false);
      expect(res.isGroundTruthAvailable).toBe(false);
      expect(res.isEvaluatedStatus).toBe(false);
    });

    it('MF-02: Phase 5 orchestrator and tabs share consistent gate decision under contradiction', () => {
      const contradictoryEval = {
        ...baseValidEval,
        events_analyzed: 5000, // Contradicts matrix sum 202
        evidence_card_json: {
          baseline_summary: {
            BASELINE_A_MINIMAL_IOC: { precision: 0.95, recall: 0.80, f1_score: 0.87 },
          },
        },
      } as any;

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: BASE_RULE,
          evaluations: [contradictoryEval],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Tab B scorecard: metrics withheld due to contradiction
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="metrics-ineligible-notice"]').text()).toContain('contradicts confusion matrix sum');

      // Standalone Tab C with same evaluation: must also withhold metrics under shared gate logic
      const wrapperTabC = mount(TabBehavioralRobustness, {
        props: {
          evaluation: contradictoryEval,
          rule: BASE_RULE,
        },
      });
      expect(wrapperTabC.find('[data-testid="robustness-gate-notice"]').exists()).toBe(true);
      expect(wrapperTabC.text()).toContain('WITHHELD (GT_GATE)');
      expect(wrapperTabC.text()).toContain('contradicts confusion matrix sum');
    });
  });

  // -------------------------------------------------------------
  // MF-03 & MF-04: Replay Accounting & Raw Match Hardening
  // -------------------------------------------------------------
  describe('MF-03 & MF-04: Replay Accounting & Raw Match Hardening', () => {
    it('MF-03: Rejects malformed replay_status values without throwing', () => {
      expect(() => deriveReplayNonMatches({ events_evaluated: 100, match_count: 5, execution_error_count: 0, replay_status: 12345 } as any)).not.toThrow();
      expect(deriveReplayNonMatches({ events_evaluated: 100, match_count: 5, execution_error_count: 0, replay_status: 12345 } as any)).toBeNull();
      expect(deriveReplayNonMatches({ events_evaluated: 100, match_count: 5, execution_error_count: 0, replay_status: null } as any)).toBeNull();
      expect(deriveReplayNonMatches({ events_evaluated: 100, match_count: 5, execution_error_count: 0, replay_status: 'FAIL' } as any)).toBeNull();
    });

    it('MF-04: Rejects arbitrary object-to-string coercion and detects malformed raw matches', () => {
      // Malformed event_id (object)
      const badEventId = [{ event_id: { id: "bad" }, timestamp: "2025-11-03", matched_predicates: [] }];
      expect(validateRawMatches(badEventId).state).toBe('MALFORMED');

      // Malformed timestamp (boolean)
      const badTs = [{ event_id: "e1", timestamp: true, matched_predicates: [] }];
      expect(validateRawMatches(badTs).state).toBe('MALFORMED');

      // Malformed matched_predicates entry (non-string inside array)
      const badPred = [{ event_id: "e1", timestamp: "2025-11-03", matched_predicates: [12345] }];
      expect(validateRawMatches(badPred).state).toBe('MALFORMED');

      // Malformed selected_field_values (object inside CommandLine)
      const badSf = [{ event_id: "e1", timestamp: "2025-11-03", selected_field_values: { CommandLine: { cmd: "test" } } }];
      expect(validateRawMatches(badSf).state).toBe('MALFORMED');
    });

    it('MF-04: Preserves genuine numeric zero in event_id, timestamp, and field values', () => {
      const validZeroMatches = [{
        event_id: 0,
        timestamp: 0,
        selected_field_values: { CommandLine: 0 },
        matched_predicates: ["sel_zero"],
        notice: "Valid zero match",
      }];

      const res = validateRawMatches(validZeroMatches);
      expect(res.state).toBe('RECORDED');
      expect(res.matches.length).toBe(1);
      expect(res.matches[0].event_id).toBe('0');
      expect(res.matches[0].timestamp).toBe('0');
      expect(res.matches[0].command_or_image).toBe('0');
      expect(res.matches[0].predicate_state).toBe('RECORDED');
    });
  });
});
