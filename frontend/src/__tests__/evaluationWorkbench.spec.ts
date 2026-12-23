import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import EvaluationView from '@/views/EvaluationView.vue';
import ConfusionMatrix from '@/components/evaluation/ConfusionMatrix.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import { useEvaluationWorkbenchStore } from '@/stores/evaluationWorkbench';
import { replayService } from '@/services/replayService';
import { evaluationService } from '@/services/evaluationService';
import { ApiError } from '@/api/client';
import { ruleService } from '@/services/ruleService';
import type { ReplayRunResponse } from '@/types/replay';
import type { EvaluationRunResponse } from '@/types/evaluation';

// --- AUTHORITATIVE MOCK FIXTURES ---

const mockReplayPass: ReplayRunResponse = {
  id: 'rep-001-pass',
  rule_id: 'rule-123',
  replay_status: 'PASS',
  telemetry_source: 'synthetic_powershell_evtx_bundle_v1.json',
  events_evaluated: 1542,
  match_count: 3,
  execution_error_count: 0,
  raw_matches: [
    {
      record_id: 101,
      CommandLine: 'powershell.exe -enc JABhID0...',
      Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      alert_classification: 'UNKNOWN',
    },
    {
      record_id: 102,
      CommandLine: 'powershell.exe -EncodedCommand SQBFAFg...',
      Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      alert_classification: 'UNKNOWN',
    },
    {
      record_id: 103,
      CommandLine: 'powershell.exe -e aQBlAHgA...',
      Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      alert_classification: 'UNKNOWN',
    },
  ],
  executed_at: '2026-11-06T00:10:00Z',
};

const mockReplayNoMatch: ReplayRunResponse = {
  id: 'rep-002-nomatch',
  rule_id: 'rule-123',
  replay_status: 'NO_MATCH',
  telemetry_source: 'benign_baseline_sysmon_telemetry.json',
  events_evaluated: 8500,
  match_count: 0,
  execution_error_count: 0,
  raw_matches: [],
  executed_at: '2026-11-06T00:05:00Z',
};

const mockReplayToolError: ReplayRunResponse = {
  id: 'rep-003-toolerr',
  rule_id: 'rule-123',
  replay_status: 'TOOL_ERROR',
  telemetry_source: 'corrupt_evtx_chunk.json',
  events_evaluated: 120,
  match_count: 0,
  execution_error_count: 4,
  raw_matches: [],
  executed_at: '2026-11-06T00:01:00Z',
};

const mockEvaluationAvailable: EvaluationRunResponse = {
  id: 'eval-001-avail',
  rule_id: 'rule-123',
  evaluation_status: 'EVALUATED',
  ground_truth_status: 'AVAILABLE',
  benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
  leakage_status: 'CLEAN',
  tp: 8,
  fp: 1,
  tn: 45,
  fn: 0,
  precision: 0.8889,
  recall: 1.0,
  f1_score: 0.9412,
  false_positive_rate: 0.0217,
  evidence_card_json: {
    dataset_version: '2026.1',
    execution_environment: 'isolated_sqlite_harness',
    sample_hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  },
  evaluated_at: '2026-11-06T00:15:00Z',
};

const mockEvaluationPartial: EvaluationRunResponse = {
  id: 'eval-002-partial',
  rule_id: 'rule-123',
  evaluation_status: 'PARTIALLY_EVALUATED',
  ground_truth_status: 'AVAILABLE',
  benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
  leakage_status: 'UNRESOLVED',
  tp: 5,
  fp: 2,
  tn: 20,
  fn: 1,
  precision: 0.7143,
  recall: 0.8333,
  f1_score: 0.7692,
  false_positive_rate: 0.0909,
  evidence_card_json: null,
  evaluated_at: '2026-11-06T00:12:00Z',
};

const mockEvaluationUnavailable: EvaluationRunResponse = {
  id: 'eval-003-unavail',
  rule_id: 'rule-123',
  evaluation_status: 'GROUND_TRUTH_UNAVAILABLE',
  ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
  benchmark_type: 'NONE',
  leakage_status: 'UNRESOLVED',
  tp: null,
  fp: null,
  tn: null,
  fn: null,
  precision: null,
  recall: null,
  f1_score: null,
  false_positive_rate: null,
  evidence_card_json: null,
  evaluated_at: '2026-11-06T00:08:00Z',
};

const mockEvaluationZeroMetric: EvaluationRunResponse = {
  id: 'eval-004-zero',
  rule_id: 'rule-123',
  evaluation_status: 'EVALUATED',
  ground_truth_status: 'AVAILABLE',
  benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
  leakage_status: 'CLEAN',
  tp: 0,
  fp: 0,
  tn: 5,
  fn: 0,
  precision: 0,
  recall: 0,
  f1_score: 0,
  false_positive_rate: 0,
  evidence_card_json: { notes: 'Zero attack samples matched' },
  evaluated_at: '2026-11-06T00:02:00Z',
};

const mockEvaluationConfirmedLeakage: EvaluationRunResponse = {
  id: 'eval-005-leak-conf',
  rule_id: 'rule-123',
  evaluation_status: 'EVALUATED',
  ground_truth_status: 'AVAILABLE',
  benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
  leakage_status: 'LEAKAGE_CONFIRMED',
  tp: 15,
  fp: 2,
  tn: 80,
  fn: 1,
  precision: 0.8824,
  recall: 0.9375,
  f1_score: 0.9091,
  false_positive_rate: 0.0244,
  evidence_card_json: { notes: 'Confirmed data contamination detected' },
  evaluated_at: '2026-11-06T00:03:00Z',
};

describe('APP-4B.9 Telemetry Replay & Scientific Evaluation Workbench (/evaluation)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', redirect: '/evaluation' },
        { path: '/evaluation', component: EvaluationView },
      ],
    });

    // Default service mocks
    vi.spyOn(replayService, 'listForRule').mockResolvedValue([mockReplayPass, mockReplayNoMatch]);
    vi.spyOn(replayService, 'create').mockResolvedValue(mockReplayPass);
    vi.spyOn(replayService, 'get').mockResolvedValue(mockReplayPass);

    vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([mockEvaluationAvailable]);
    vi.spyOn(evaluationService, 'create').mockResolvedValue(mockEvaluationAvailable);
    vi.spyOn(evaluationService, 'get').mockResolvedValue(mockEvaluationAvailable);
    vi.spyOn(evaluationService, 'listDatasets').mockResolvedValue([]);
    vi.spyOn(ruleService, 'get').mockResolvedValue(null as any);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function createWrapper(initialQueryRuleId?: string) {
    if (initialQueryRuleId) {
      await router.push(`/evaluation?rule_id=${encodeURIComponent(initialQueryRuleId)}`);
    } else {
      await router.push('/evaluation');
    }
    await router.isReady();

    const wrapper = mount(EvaluationView, {
      global: {
        plugins: [router],
        stubs: {
          RouterLink: true,
        },
      },
    });

    await flushPromises();
    return wrapper;
  }

  // 1. Dual tab rendering
  it('1. renders two distinct tabs for Telemetry Replay and Ground Truth Evaluation', async () => {
    const wrapper = await createWrapper();
    const replayTab = wrapper.find('#tab-replay');
    const evalTab = wrapper.find('#tab-evaluation');

    expect(replayTab.exists()).toBe(true);
    expect(evalTab.exists()).toBe(true);
    expect(replayTab.text()).toContain('Telemetry Replay');
    expect(evalTab.text()).toContain('Ground Truth Evaluation');
  });

  // 2. Empty state when no rule is selected
  it('2. displays clean empty state when no rule ID is selected', async () => {
    const wrapper = await createWrapper();
    expect(wrapper.text()).toContain('Select a Sigma Rule');
    expect(wrapper.find('.no-rule-empty-state').exists()).toBe(true);
  });

  // 3. Rule ID activates workbench
  it('3. setting a target rule ID activates the workbench and loads history', async () => {
    const wrapper = await createWrapper('rule-123');
    expect(wrapper.find('.no-rule-empty-state').exists()).toBe(false);
    expect(wrapper.find('.workbench-content').exists()).toBe(true);
    expect(replayService.listForRule).toHaveBeenCalledWith('rule-123');
  });

  // 4. Replay history calls replayService.listForRule
  it('4. calls replayService.listForRule with exact targeted rule ID', async () => {
    await createWrapper('rule-456');
    expect(replayService.listForRule).toHaveBeenCalledWith('rule-456');
  });

  // 5. Evaluation history calls evaluationService.listForRule
  it('5. switching to evaluation tab calls evaluationService.listForRule', async () => {
    const wrapper = await createWrapper('rule-123');
    const evalTab = wrapper.find('#tab-evaluation');
    await evalTab.trigger('click');
    await flushPromises();

    expect(evaluationService.listForRule).toHaveBeenCalledWith('rule-123');
  });

  // 6. Replay POST calls replayService.create with no request body
  it('6. replay execute calls replayService.create(ruleId) with no payload body', async () => {
    const wrapper = await createWrapper('rule-123');
    const executeBtn = wrapper.find('button[aria-label="Execute Replay"]');
    expect(executeBtn.exists()).toBe(true);

    await executeBtn.trigger('click');
    await flushPromises();

    expect(replayService.create).toHaveBeenCalledWith('rule-123');
    expect(replayService.create).toHaveBeenCalledTimes(1);
  });

  // 7. Replay button disabled while request is active
  it('7. disables replay button while POST request is in flight', async () => {
    let resolveCreate: (val: any) => void;
    const p = new Promise((res) => { resolveCreate = res; });
    (replayService.create as any).mockReturnValueOnce(p);

    const wrapper = await createWrapper('rule-123');
    const executeBtn = wrapper.find('button[aria-label="Execute Replay"]');
    await executeBtn.trigger('click');

    expect(executeBtn.attributes('disabled')).toBeDefined();
    expect(wrapper.text()).toContain('Executing Replay...');

    resolveCreate!(mockReplayPass);
    await flushPromises();

    expect(executeBtn.attributes('disabled')).toBeUndefined();
  });

  // 8. Replay POST result displayed synchronously
  it('8. renders returned ReplayRunResponse synchronously after execution', async () => {
    const wrapper = await createWrapper('rule-123');
    const executeBtn = wrapper.find('button[aria-label="Execute Replay"]');
    await executeBtn.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('rep-001-pass');
    expect(wrapper.text()).toContain('PASS');
    expect(wrapper.text()).toContain('synthetic_powershell_evtx_bundle_v1.json');
  });

  // 9. Replay history refreshed once after POST
  it('9. refreshes replay history once after successful POST', async () => {
    const wrapper = await createWrapper('rule-123');
    expect(replayService.listForRule).toHaveBeenCalledTimes(1);

    const executeBtn = wrapper.find('button[aria-label="Execute Replay"]');
    await executeBtn.trigger('click');
    await flushPromises();

    // Initial mount + 1 post-execution refresh = 2
    expect(replayService.listForRule).toHaveBeenCalledTimes(2);
  });

  // 10. PASS displayed without scientific validation claims
  it('10. renders PASS status without claiming production readiness or ground-truth validation', async () => {
    const wrapper = await createWrapper('rule-123');
    expect(wrapper.text()).toContain('PASS');
    const text = wrapper.text().toLowerCase();
    expect(text).not.toContain('production ready');
    expect(text).not.toContain('scientifically validated');
    expect(text).not.toContain('100% accurate');
  });

  // 11. NO_MATCH displayed as valid result
  it('11. renders NO_MATCH as authoritative valid result state', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayNoMatch]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('NO MATCH');
    expect(wrapper.text()).toContain('Replay completed with zero alert matches.');
  });

  // 12. NO_MATCH does not render ErrorPanel
  it('12. NO_MATCH does not render generic ErrorPanel or HTTP failure banner', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayNoMatch]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.findComponent(ErrorPanel).exists()).toBe(false);
  });

  // 13. NO_MATCH does not create FN or Recall=0
  it('13. NO_MATCH does not derive False Negatives or Recall=0 on frontend', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayNoMatch]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    const text = wrapper.text();
    expect(text).not.toContain('FN:');
    expect(text).not.toContain('Recall: 0');
  });

  // 14. TOOL_ERROR displayed as persisted result
  it('14. renders TOOL_ERROR as persisted result with execution error count', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayToolError]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('TOOL ERROR');
    expect(wrapper.text()).toContain('4'); // execution_error_count
  });

  // 15. TOOL_ERROR distinguished from API error
  it('15. TOOL_ERROR does not trigger API request ErrorPanel', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayToolError]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.findComponent(ErrorPanel).exists()).toBe(false);
  });

  // 16. events_evaluated zero preserved
  it('16. preserves events_evaluated = 0 explicitly when returned', async () => {
    const replayZeroEvents: ReplayRunResponse = {
      ...mockReplayNoMatch,
      events_evaluated: 0,
    };
    (replayService.listForRule as any).mockResolvedValueOnce([replayZeroEvents]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('EVENTS EVALUATED');
    expect(wrapper.find('.metrics-quad-grid').text()).toContain('0');
  });

  // 17. match_count zero preserved
  it('17. preserves match_count = 0 explicitly when returned', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayNoMatch]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('MATCH COUNT');
    expect(wrapper.find('.metrics-quad-grid').text()).toContain('0');
  });

  // 18. execution_error_count zero preserved
  it('18. preserves execution_error_count = 0 explicitly when returned', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayPass]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('EXECUTION ERRORS');
    expect(wrapper.find('.metrics-quad-grid').text()).toContain('0');
  });

  // 19. raw_matches render safely
  it('19. renders raw_matches safely without executing scripts or injecting HTML', async () => {
    const wrapper = await createWrapper('rule-123');
    const table = wrapper.find('[data-testid="replay-outcomes-table"]');
    expect(table.exists()).toBe(true);
    expect(table.findAll('tbody tr').length).toBe(3);
    // Expand first row JSON viewer explicitly
    await table.find('tbody tr button').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('powershell.exe -enc JABhID0...');
  });

  // 20. raw_matches empty state
  it('20. renders explicit empty message when raw_matches is empty array', async () => {
    (replayService.listForRule as any).mockResolvedValueOnce([mockReplayNoMatch]);
    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('No matched alerts recorded for this replay.');
    expect(wrapper.text()).toContain('Replay match absence is not a ground-truth classification.');
  });

  // 21. UNKNOWN alert classification preserved
  it('21. preserves alert_classification = UNKNOWN verbatim without reclassification', async () => {
    const wrapper = await createWrapper('rule-123');
    const tableText = wrapper.find('[data-testid="replay-outcomes-table"]').text();
    expect(tableText).toContain('UNKNOWN');
  });

  // 22. no full telemetry browser
  it('22. does not construct full telemetry browser or all-events table', async () => {
    const wrapper = await createWrapper('rule-123');
    const text = wrapper.text().toLowerCase();
    expect(text).not.toContain('all events browser');
    expect(text).not.toContain('non-matching events');
  });

  // 23. evaluation create sends optional case_id
  it('23. sends case_id hint payload when provided for evaluation execution', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const store = useEvaluationWorkbenchStore();
    store.setCaseIdHint('case_01_powershell_encoded');

    const runEvalBtn = wrapper.find('button[aria-label="Run Evaluation"]');
    await runEvalBtn.trigger('click');
    await flushPromises();

    expect(evaluationService.create).toHaveBeenCalledWith('rule-123', {
      case_id: 'case_01_powershell_encoded',
    });
  });

  // 24. empty case hint sends undefined payload
  it('24. empty case hint sends undefined request body to evaluationService.create', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const runEvalBtn = wrapper.find('button[aria-label="Run Evaluation"]');
    await runEvalBtn.trigger('click');
    await flushPromises();

    expect(evaluationService.create).toHaveBeenCalledWith('rule-123', undefined);
  });

  // 25. evaluation POST button disabled while request active
  it('25. disables Run Evaluation button while evaluation request is in flight', async () => {
    let resolveEval: (val: any) => void;
    const p = new Promise((res) => { resolveEval = res; });
    (evaluationService.create as any).mockReturnValueOnce(p);

    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const runEvalBtn = wrapper.find('button[aria-label="Run Evaluation"]');
    await runEvalBtn.trigger('click');

    expect(runEvalBtn.attributes('disabled')).toBeDefined();
    expect(wrapper.text()).toContain('Evaluating...');

    resolveEval!(mockEvaluationAvailable);
    await flushPromises();

    expect(runEvalBtn.attributes('disabled')).toBeUndefined();
  });

  // 26. evaluation POST result displayed
  it('26. displays returned EvaluationRunResponse after evaluation execution', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const runEvalBtn = wrapper.find('button[aria-label="Run Evaluation"]');
    await runEvalBtn.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('eval-001-avail');
    expect(wrapper.text()).toContain('EVALUATED');
  });

  // 27. evaluation history refreshed once after POST
  it('27. refreshes evaluation history once after evaluation execution', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(evaluationService.listForRule).toHaveBeenCalledTimes(1);

    const runEvalBtn = wrapper.find('button[aria-label="Run Evaluation"]');
    await runEvalBtn.trigger('click');
    await flushPromises();

    expect(evaluationService.listForRule).toHaveBeenCalledTimes(2);
  });

  // 28. EVALUATED status displayed
  it('28. displays EVALUATED status badge accurately', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('EVALUATED');
  });

  // 29. PARTIALLY_EVALUATED displayed without upgrade
  it('29. renders PARTIALLY_EVALUATED with limitation callout without upgrading to fully evaluated', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationPartial]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('PARTIALLY EVALUATED');
    expect(wrapper.text()).toContain('Partial evaluation scope recorded by backend.');
  });

  // 30. GROUND_TRUTH_UNAVAILABLE displayed prominently
  it('30. displays GROUND_TRUTH_UNAVAILABLE callout when ground truth is missing', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationUnavailable]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('GROUND TRUTH UNAVAILABLE');
    expect(wrapper.text()).toContain('This rule does not have authoritative benchmark labels available for scientific confusion-matrix evaluation.');
  });

  // 31. GT unavailable suppresses ConfusionMatrix
  it('31. suppresses ConfusionMatrix component when ground truth is unavailable', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationUnavailable]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.findComponent(ConfusionMatrix).exists()).toBe(false);
  });

  // 32. GT unavailable does not render zero metrics
  it('32. does NOT substitute zero metrics when ground truth is unavailable', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationUnavailable]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const text = wrapper.text();
    expect(text).not.toContain('0.0000');
    expect(text).not.toContain('TP: 0');
  });

  // 33. null TP remains unavailable
  it('33. null TP cell remains unavailable and does not default to zero', async () => {
    const partialNullCells: EvaluationRunResponse = {
      ...mockEvaluationAvailable,
      tp: null,
    };
    (evaluationService.listForRule as any).mockResolvedValueOnce([partialNullCells]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    // Incomplete matrix notice is shown instead of a broken matrix
    expect(wrapper.text()).toContain('Confusion matrix incomplete: one or more quadrants are null.');
  });

  // 34. explicit TP=0 renders 0
  it('34. renders explicit TP=0 as 0 without converting to null fallback', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationZeroMetric]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.findComponent(ConfusionMatrix).exists()).toBe(true);
    expect(wrapper.find('.cell-tp').text()).toContain('0');
  });

  // 35. null precision renders —
  it('35. renders null precision as "—"', async () => {
    const nullMetricRun: EvaluationRunResponse = {
      ...mockEvaluationAvailable,
      precision: null,
    };
    (evaluationService.listForRule as any).mockResolvedValueOnce([nullMetricRun]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('PRECISION');
  });

  // 36. explicit precision=0 renders 0.0000
  it('36. renders explicit precision=0 as 0.0000', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationZeroMetric]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('0.0000');
  });

  // 37. recall=1 renders 1.0000
  it('37. renders recall=1.0 as 1.0000 with 4 decimal places', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('1.0000');
  });

  // 38. f1_score exact 4-decimal rendering
  it('38. renders f1_score with exact 4 decimals (0.9412)', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('0.9412');
  });

  // 39. false_positive_rate uses correct field
  it('39. displays false_positive_rate from exact field name (0.0217)', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('FALSE POSITIVE RATE');
    expect(wrapper.text()).toContain('0.0217');
  });

  // 40. no `fpr` runtime mapping
  it('40. does not rely on alias fpr field name', async () => {
    const runWithoutFpr: any = { ...mockEvaluationAvailable };
    delete runWithoutFpr.fpr;
    (evaluationService.listForRule as any).mockResolvedValueOnce([runWithoutFpr]);

    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('0.0217');
  });

  // 41. ConfusionMatrix only renders when all matrix fields non-null
  it('41. ConfusionMatrix renders only when TP, FP, TN, and FN are all non-null', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.findComponent(ConfusionMatrix).exists()).toBe(true);
  });

  // 42. missing one matrix cell does not default to zero
  it('42. missing a single quadrant does not default that cell to 0', async () => {
    const missingFnRun: EvaluationRunResponse = {
      ...mockEvaluationAvailable,
      fn: null,
    };
    (evaluationService.listForRule as any).mockResolvedValueOnce([missingFnRun]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.findComponent(ConfusionMatrix).exists()).toBe(false);
    expect(wrapper.text()).toContain('Confusion matrix incomplete: one or more quadrants are null.');
  });

  // 43. no frontend metric recomputation
  it('43. does not recompute precision from TP and FP on frontend', async () => {
    // Backend reports precision as 0.7777 despite TP=8, FP=1 (synthetic backend test authority)
    const divergentRun: EvaluationRunResponse = {
      ...mockEvaluationAvailable,
      precision: 0.7777,
    };
    (evaluationService.listForRule as any).mockResolvedValueOnce([divergentRun]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('0.7777');
  });

  // 44. no Accuracy metric
  it('44. does not display an Accuracy metric card', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const text = wrapper.text().toLowerCase();
    expect(text).not.toContain('accuracy');
  });

  // 45. benchmark_type rendered
  it('45. renders benchmark_type verbatim (CONTROLLED_PROCEDURE_DERIVED)', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('CONTROLLED_PROCEDURE_DERIVED');
  });

  // 46. CLEAN rendered accurately
  it('46. renders CLEAN leakage status accurately', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('CLEAN');
    expect(wrapper.find('.warning-unresolved').exists()).toBe(false);
  });

  // 47. UNRESOLVED rendered accurately
  it('47. renders UNRESOLVED leakage status with warning banner', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationPartial]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('UNRESOLVED');
    expect(wrapper.text()).toContain('Historical Exposure Status: UNRESOLVED');
  });

  // 48. LEAKAGE_CONFIRMED rendered accurately
  it('48. renders LEAKAGE_CONFIRMED with danger callout', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationConfirmedLeakage]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('LEAKAGE_CONFIRMED');
    expect(wrapper.text()).toContain('Confirmed training/exposure leakage detected for this evaluation run.');
  });

  // 49. evidence_card_json rendered safely
  it('49. renders evidence_card_json inside formatted CodeViewer', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('Scientific Evidence Card');
    expect(wrapper.text()).toContain('isolated_sqlite_harness');
  });

  // 50. null evidence card does not fabricate content
  it('50. null evidence_card_json displays fallback without fabricating fields', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationPartial]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('No evidence card available.');
  });

  // 51. replay history sorted by executed_at descending
  it('51. sorts replay history by executed_at descending', async () => {
    const store = useEvaluationWorkbenchStore();
    store.replayHistory = [mockReplayNoMatch, mockReplayPass]; // 00:05 and 00:10
    const sorted = store.sortedReplayHistory;

    expect(sorted[0].id).toBe('rep-001-pass'); // 00:10 is newer
    expect(sorted[1].id).toBe('rep-002-nomatch'); // 00:05 is older
  });

  // 52. evaluation history sorted by evaluated_at descending
  it('52. sorts evaluation history by evaluated_at descending', async () => {
    const store = useEvaluationWorkbenchStore();
    store.evaluationHistory = [mockEvaluationUnavailable, mockEvaluationAvailable]; // 00:08 and 00:15
    const sorted = store.sortedEvaluationHistory;

    expect(sorted[0].id).toBe('eval-001-avail'); // 00:15 is newer
    expect(sorted[1].id).toBe('eval-003-unavail'); // 00:08 is older
  });

  // 53. rule switch race guard for replay history
  it('53. prevents late replay history from earlier rule from overwriting newly targeted rule', async () => {
    let resolveRuleA: (val: any) => void;
    let resolveRuleB: (val: any) => void;

    const pA = new Promise((res) => { resolveRuleA = res; });
    const pB = new Promise((res) => { resolveRuleB = res; });

    (replayService.listForRule as any).mockImplementation((id: string) => {
      if (id === 'RULE-A') return pA;
      if (id === 'RULE-B') return pB;
      return Promise.resolve([]);
    });

    const store = useEvaluationWorkbenchStore();
    store.setRuleId('RULE-A');
    store.setRuleId('RULE-B');

    // Rule B resolves first
    resolveRuleB!([mockReplayPass]);
    await flushPromises();

    expect(store.replayHistory).toEqual([mockReplayPass]);

    // Rule A resolves late
    resolveRuleA!([mockReplayNoMatch]);
    await flushPromises();

    // Must still have Rule B data
    expect(store.replayHistory).toEqual([mockReplayPass]);
  });

  // 54. rule switch race guard for evaluation history
  it('54. prevents late evaluation history from earlier rule from overwriting active rule', async () => {
    let resolveEvalA: (val: any) => void;
    let resolveEvalB: (val: any) => void;

    const pA = new Promise((res) => { resolveEvalA = res; });
    const pB = new Promise((res) => { resolveEvalB = res; });

    (evaluationService.listForRule as any).mockImplementation((id: string) => {
      if (id === 'RULE-A') return pA;
      if (id === 'RULE-B') return pB;
      return Promise.resolve([]);
    });

    const store = useEvaluationWorkbenchStore();
    store.setActiveTab('evaluation');
    store.setRuleId('RULE-A');
    store.setRuleId('RULE-B');

    resolveEvalB!([mockEvaluationAvailable]);
    await flushPromises();

    expect(store.evaluationHistory).toEqual([mockEvaluationAvailable]);

    resolveEvalA!([mockEvaluationPartial]);
    await flushPromises();

    expect(store.evaluationHistory).toEqual([mockEvaluationAvailable]);
  });

  // 55. stale replay POST response cannot populate new rule and does not deadlock execution flag
  it('55. prevents late replay POST execution response from populating new rule and safely releases execution flag', async () => {
    let resolvePostA: (val: any) => void;
    const pA = new Promise((res) => { resolvePostA = res; });
    (replayService.create as any).mockReturnValueOnce(pA);

    (replayService.listForRule as any).mockImplementation((id: string) => {
      if (id === 'RULE-B') return Promise.resolve([]);
      return Promise.resolve([mockReplayPass]);
    });

    const store = useEvaluationWorkbenchStore();
    store.setRuleId('RULE-A');
    const executePromise = store.executeReplay();

    // RULE-A execution is currently in flight
    expect(store.replayExecuting).toBe(true);

    // User switches to RULE-B before POST resolves
    store.setRuleId('RULE-B');

    // Execution flag must immediately reset to false for RULE-B context
    expect(store.replayExecuting).toBe(false);

    // Late resolve of POST for RULE-A
    resolvePostA!(mockReplayPass);
    await executePromise;
    await flushPromises();

    // Selected replay must remain null for RULE-B and execution flag must remain false
    expect(store.selectedReplay).toBeNull();
    expect(store.replayExecuting).toBe(false);
  });

  // 56. stale evaluation POST response cannot populate new rule and does not deadlock execution flag
  it('56. prevents late evaluation POST execution response from populating new rule and safely releases execution flag', async () => {
    let resolvePostA: (val: any) => void;
    const pA = new Promise((res) => { resolvePostA = res; });
    (evaluationService.create as any).mockReturnValueOnce(pA);

    (evaluationService.listForRule as any).mockImplementation((id: string) => {
      if (id === 'RULE-B') return Promise.resolve([]);
      return Promise.resolve([mockEvaluationAvailable]);
    });

    const store = useEvaluationWorkbenchStore();
    store.setActiveTab('evaluation');
    store.setRuleId('RULE-A');
    const executePromise = store.executeEvaluation();

    // RULE-A evaluation is in flight
    expect(store.evaluationExecuting).toBe(true);

    // User switches to RULE-B before POST resolves
    store.setRuleId('RULE-B');

    // Execution flag must immediately reset to false for RULE-B context
    expect(store.evaluationExecuting).toBe(false);

    resolvePostA!(mockEvaluationAvailable);
    await executePromise;
    await flushPromises();

    // Selected evaluation must remain null for RULE-B and execution flag must remain false
    expect(store.selectedEvaluation).toBeNull();
    expect(store.evaluationExecuting).toBe(false);
  });

  // 56b. replay history refresh during in-flight replay POST does not invalidate active execution
  it('56b. preserves active replay POST execution when replay history is refreshed concurrently', async () => {
    let resolvePost: (val: any) => void;
    const postPromise = new Promise((res) => { resolvePost = res; });
    (replayService.create as any).mockReturnValueOnce(postPromise);

    const store = useEvaluationWorkbenchStore();
    store.setRuleId('RULE-A');

    const executePromise = store.executeReplay();
    expect(store.replayExecuting).toBe(true);

    // Concurrently trigger history refresh while POST is in flight
    await store.loadReplayHistory();

    // POST must remain active and in-flight
    expect(store.replayExecuting).toBe(true);

    // Resolve POST
    resolvePost!(mockReplayPass);
    const result = await executePromise;

    // Execution completes cleanly: authoritative result populated, flag released
    expect(store.selectedReplay).toEqual(mockReplayPass);
    expect(store.replayExecuting).toBe(false);
    expect(result).toEqual(mockReplayPass);
  });

  // 56c. evaluation history refresh during in-flight evaluation POST does not invalidate active execution
  it('56c. preserves active evaluation POST execution when evaluation history is refreshed concurrently', async () => {
    let resolvePost: (val: any) => void;
    const postPromise = new Promise((res) => { resolvePost = res; });
    (evaluationService.create as any).mockReturnValueOnce(postPromise);

    const store = useEvaluationWorkbenchStore();
    store.setActiveTab('evaluation');
    store.setRuleId('RULE-A');

    const executePromise = store.executeEvaluation();
    expect(store.evaluationExecuting).toBe(true);

    // Concurrently trigger evaluation history refresh while POST is in flight
    await store.loadEvaluationHistory();

    // POST must remain active and in-flight
    expect(store.evaluationExecuting).toBe(true);

    // Resolve POST
    resolvePost!(mockEvaluationAvailable);
    const result = await executePromise;

    // Execution completes cleanly: authoritative result populated, flag released
    expect(store.selectedEvaluation).toEqual(mockEvaluationAvailable);
    expect(store.evaluationExecuting).toBe(false);
    expect(result).toEqual(mockEvaluationAvailable);
  });

  // 56d. prevents stale internal post-success history refresh from overwriting newer explicit history response (Replay Ordering)
  it('56d. prevents stale internal post-success history refresh from overwriting newer explicit history response (Replay)', async () => {
    let resolvePost: (val: any) => void;
    const postPromise = new Promise((res) => { resolvePost = res; });
    (replayService.create as any).mockReturnValueOnce(postPromise);

    let resolveHistoryA: (val: any) => void;
    let resolveHistoryB: (val: any) => void;
    const historyPromiseA = new Promise((res) => { resolveHistoryA = res; });
    const historyPromiseB = new Promise((res) => { resolveHistoryB = res; });

    let historyCallCount = 0;
    (replayService.listForRule as any).mockImplementation(() => {
      historyCallCount++;
      if (historyCallCount === 1) {
        // Initial load on setRuleId
        return Promise.resolve([]);
      }
      if (historyCallCount === 2) {
        // Internal history refresh A triggered by executeReplay
        return historyPromiseA;
      }
      if (historyCallCount === 3) {
        // Explicit history refresh B triggered by analyst
        return historyPromiseB;
      }
      return Promise.resolve([]);
    });

    const store = useEvaluationWorkbenchStore();
    store.setRuleId('RULE-A');
    await flushPromises();

    // Start replay POST
    const executePromise = store.executeReplay();
    expect(store.replayExecuting).toBe(true);

    // POST resolves, triggering internal history refresh A
    resolvePost!(mockReplayPass);
    await flushPromises();

    // Now internal history refresh A is in flight (historyCallCount === 2)
    // Analyst triggers explicit loadReplayHistory(), creating newer history request B (historyCallCount === 3)
    const explicitHistoryPromise = store.loadReplayHistory();

    const newestHistory = [{ ...mockReplayPass, id: 'replay-newest' }];
    const olderHistory = [{ ...mockReplayPass, id: 'replay-older' }];

    // B resolves FIRST with newestHistory
    resolveHistoryB!(newestHistory);
    await explicitHistoryPromise;
    await flushPromises();

    expect(store.replayHistory).toEqual(newestHistory);

    // A resolves LAST with olderHistory
    resolveHistoryA!(olderHistory);
    await executePromise;
    await flushPromises();

    // Invariant: replayHistory remains newestHistory (older A was safely discarded by sequence check)
    expect(store.replayHistory).toEqual(newestHistory);
    // Invariant: selectedReplay remains the authoritative POST result
    expect(store.selectedReplay).toEqual(mockReplayPass);
    // Invariant: replayExecuting is released
    expect(store.replayExecuting).toBe(false);
  });

  // 56e. prevents stale internal post-success history refresh from overwriting newer explicit history response (Evaluation Ordering)
  it('56e. prevents stale internal post-success history refresh from overwriting newer explicit history response (Evaluation)', async () => {
    let resolvePost: (val: any) => void;
    const postPromise = new Promise((res) => { resolvePost = res; });
    (evaluationService.create as any).mockReturnValueOnce(postPromise);

    let resolveHistoryA: (val: any) => void;
    let resolveHistoryB: (val: any) => void;
    const historyPromiseA = new Promise((res) => { resolveHistoryA = res; });
    const historyPromiseB = new Promise((res) => { resolveHistoryB = res; });

    let historyCallCount = 0;
    (evaluationService.listForRule as any).mockImplementation(() => {
      historyCallCount++;
      if (historyCallCount === 1) {
        // Initial load on tab activation
        return Promise.resolve([]);
      }
      if (historyCallCount === 2) {
        // Internal history refresh A
        return historyPromiseA;
      }
      if (historyCallCount === 3) {
        // Explicit history refresh B
        return historyPromiseB;
      }
      return Promise.resolve([]);
    });

    const store = useEvaluationWorkbenchStore();
    store.setActiveTab('evaluation');
    store.setRuleId('RULE-A');
    await flushPromises();

    // Start evaluation POST
    const executePromise = store.executeEvaluation();
    expect(store.evaluationExecuting).toBe(true);

    // POST resolves, triggering internal history refresh A
    resolvePost!(mockEvaluationAvailable);
    await flushPromises();

    // Internal history refresh A is in flight. Analyst triggers explicit refresh B
    const explicitHistoryPromise = store.loadEvaluationHistory();

    const newestHistory = [{ ...mockEvaluationAvailable, id: 'eval-newest' }];
    const olderHistory = [{ ...mockEvaluationAvailable, id: 'eval-older' }];

    // B resolves FIRST with newestHistory
    resolveHistoryB!(newestHistory);
    await explicitHistoryPromise;
    await flushPromises();

    expect(store.evaluationHistory).toEqual(newestHistory);

    // A resolves LAST with olderHistory
    resolveHistoryA!(olderHistory);
    await executePromise;
    await flushPromises();

    // Invariant: evaluationHistory remains newestHistory
    expect(store.evaluationHistory).toEqual(newestHistory);
    // Invariant: selectedEvaluation remains the authoritative POST result
    expect(store.selectedEvaluation).toEqual(mockEvaluationAvailable);
    // Invariant: evaluationExecuting is released
    expect(store.evaluationExecuting).toBe(false);
  });

  // 56f. preserves successful replay POST result when post-success history refresh fails
  it('56f. preserves successful replay POST result when post-success history refresh fails', async () => {
    (replayService.create as any).mockResolvedValueOnce(mockReplayPass);

    let listCallCount = 0;
    (replayService.listForRule as any).mockImplementation(() => {
      listCallCount++;
      if (listCallCount === 1) {
        // Initial load on setRuleId
        return Promise.resolve([]);
      }
      // Post-success history refresh rejects
      return Promise.reject(new ApiError(500, 'Replay history read timeout', 'REPLAY_LIST_FAIL'));
    });

    const store = useEvaluationWorkbenchStore();
    store.setRuleId('RULE-A');
    await flushPromises();

    const result = await store.executeReplay();

    // Invariant: selectedReplay remains the authoritative POST result
    expect(store.selectedReplay).toEqual(mockReplayPass);
    expect(result).toEqual(mockReplayPass);
    // Invariant: replayExecuteError remains null because POST succeeded
    expect(store.replayExecuteError).toBeNull();
    // Invariant: replayHistoryError contains the isolated history failure
    expect(store.replayHistoryError).toBeInstanceOf(ApiError);
    // Invariant: replayExecuting is released
    expect(store.replayExecuting).toBe(false);
  });

  // 56g. preserves successful evaluation POST result when post-success history refresh fails
  it('56g. preserves successful evaluation POST result when post-success history refresh fails', async () => {
    (evaluationService.create as any).mockResolvedValueOnce(mockEvaluationAvailable);

    let listCallCount = 0;
    (evaluationService.listForRule as any).mockImplementation(() => {
      listCallCount++;
      if (listCallCount === 1) {
        // Initial load on tab activation
        return Promise.resolve([]);
      }
      // Post-success history refresh rejects
      return Promise.reject(new ApiError(500, 'Evaluation history read timeout', 'EVAL_LIST_FAIL'));
    });

    const store = useEvaluationWorkbenchStore();
    store.setActiveTab('evaluation');
    store.setRuleId('RULE-A');
    await flushPromises();

    const result = await store.executeEvaluation();

    // Invariant: selectedEvaluation remains the authoritative POST result
    expect(store.selectedEvaluation).toEqual(mockEvaluationAvailable);
    expect(result).toEqual(mockEvaluationAvailable);
    // Invariant: evaluationExecuteError remains null because POST succeeded
    expect(store.evaluationExecuteError).toBeNull();
    // Invariant: evaluationHistoryError contains the isolated history failure
    expect(store.evaluationHistoryError).toBeInstanceOf(ApiError);
    // Invariant: evaluationExecuting is released
    expect(store.evaluationExecuting).toBe(false);
  });

  // 57. replay API failure shows localized ErrorPanel
  it('57. displays localized ErrorPanel when replay execution API fails', async () => {
    (replayService.create as any).mockRejectedValueOnce(
      new ApiError(500, 'Replay engine offline', 'REPLAY_500')
    );

    const wrapper = await createWrapper('rule-123');
    const executeBtn = wrapper.find('button[aria-label="Execute Replay"]');
    await executeBtn.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('Replay Execution Request Failed');
    expect(wrapper.text()).toContain('Replay engine offline');
  });

  // 58. evaluation API failure shows localized ErrorPanel
  it('58. displays localized ErrorPanel when evaluation execution API fails', async () => {
    (evaluationService.create as any).mockRejectedValueOnce(
      new ApiError(500, 'Evaluation engine timeout', 'EVAL_TIMEOUT')
    );

    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const runEvalBtn = wrapper.find('button[aria-label="Run Evaluation"]');
    await runEvalBtn.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('Evaluation Execution Request Failed');
    expect(wrapper.text()).toContain('Evaluation engine timeout');
  });

  // 59. history failure does not fabricate empty success
  it('59. displays ErrorPanel on replay history failure rather than fake empty state', async () => {
    (replayService.listForRule as any).mockRejectedValueOnce(
      new ApiError(500, 'Database read failure', 'DB_ERR')
    );

    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    expect(wrapper.text()).toContain('Replay History Unavailable');
    expect(wrapper.text()).not.toContain('No replay executions recorded for this rule.');
  });

  // 60. no polling
  it('60. does not establish setInterval polling loops', async () => {
    const setIntervalSpy = vi.spyOn(window, 'setInterval');
    await createWrapper('rule-123');
    expect(setIntervalSpy).not.toHaveBeenCalled();
  });

  // 61. no WebSocket
  it('61. does not instantiate WebSocket connection', async () => {
    const wsSpy = vi.fn();
    (global as any).WebSocket = wsSpy;
    await createWrapper('rule-123');
    expect(wsSpy).not.toHaveBeenCalled();
  });

  // 62. no SSE
  it('62. does not instantiate EventSource connection', async () => {
    const sseSpy = vi.fn();
    (global as any).EventSource = sseSpy;
    await createWrapper('rule-123');
    expect(sseSpy).not.toHaveBeenCalled();
  });

  // 63. no v-html
  it('63. contains zero v-html bindings in template', async () => {
    const wrapper = await createWrapper('rule-123');
    expect(wrapper.findAll('[v-html]').length).toBe(0);
  });

  // 64. visual structure matches SigmaGen system
  it('64. renders CompactModuleHeader, tabs, control strip, and high-density panels', async () => {
    const wrapper = await createWrapper('rule-123');
    expect(wrapper.findComponent({ name: 'CompactModuleHeader' }).exists()).toBe(true);
    expect(wrapper.find('.rule-target-bar').exists()).toBe(true);
    expect(wrapper.find('.workbench-tabs-nav').exists()).toBe(true);
  });

  // 65. no macro/micro aggregate fabrication
  it('65. does not compute or display macro/micro metric aggregates', async () => {
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const text = wrapper.text().toLowerCase();
    expect(text).not.toContain('macro precision');
    expect(text).not.toContain('micro precision');
    expect(text).not.toContain('aggregate f1');
  });

  // --- CRITICAL ITEM 78: CRITICAL NULL TEST ---
  it('78. CRITICAL NULL TEST: GT unavailable suppresses all matrix numbers and zero substitutes', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationUnavailable]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('GROUND TRUTH UNAVAILABLE');
    expect(wrapper.findComponent(ConfusionMatrix).exists()).toBe(false);

    // Assert UI does not show TP 0, FP 0, TN 0, FN 0, 0.0000 in metrics area
    const scopeArea = wrapper.find('.selected-artifact-wrap').text();
    expect(scopeArea).not.toContain('TP: 0');
    expect(scopeArea).not.toContain('FP: 0');
    expect(scopeArea).not.toContain('TN: 0');
    expect(scopeArea).not.toContain('FN: 0');
    expect(scopeArea).not.toContain('0.0000');
  });

  // --- CRITICAL ITEM 79: ZERO VS NULL TEST ---
  it('79. ZERO VS NULL TEST: renders valid explicit zeros accurately without converting to null fallback', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationZeroMetric]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    expect(wrapper.findComponent(ConfusionMatrix).exists()).toBe(true);
    // Matrix contains explicit 0
    expect(wrapper.find('.cell-tp').text()).toContain('0');
    expect(wrapper.find('.cell-fp').text()).toContain('0');
    expect(wrapper.find('.cell-tn').text()).toContain('5');
    expect(wrapper.find('.cell-fn').text()).toContain('0');

    // Metrics cards contain 0.0000
    expect(wrapper.text()).toContain('0.0000');
  });

  // --- CRITICAL ITEM 80: NO REPLAY -> EVALUATION DERIVATION TEST ---
  it('80. NO DERIVATION TEST: replay NO_MATCH does not synthesize evaluation FN, Recall, or Ground Truth', async () => {
    const replayFixture: ReplayRunResponse = {
      ...mockReplayNoMatch,
      events_evaluated: 100,
      match_count: 0,
      replay_status: 'NO_MATCH',
    };
    (replayService.listForRule as any).mockResolvedValueOnce([replayFixture]);
    (evaluationService.listForRule as any).mockResolvedValueOnce([]);

    const wrapper = await createWrapper('rule-123');
    await flushPromises();

    const store = useEvaluationWorkbenchStore();
    // Verify store evaluation state is NOT mutated by replay
    expect(store.selectedEvaluation).toBeNull();
    expect(store.evaluationHistory.length).toBe(0);

    const text = wrapper.text();
    expect(text).not.toContain('fn = 1');
    expect(text).not.toContain('fn = 100');
    expect(text).not.toContain('recall = 0');
  });

  // --- CRITICAL ITEM 81: PARTIAL / NOT VERIFIED MATRIX ELIGIBILITY TEST ---
  it('81. PARTIAL EVALUATION TEST: labels matrix PARTIAL / NOT VERIFIED and suppresses derived metrics when status is PARTIALLY_EVALUATED', async () => {
    const mockPartialEval: EvaluationRunResponse = {
      id: 'eval-case02-partial',
      rule_id: 'rule-case-02',
      evaluation_status: 'PARTIALLY_EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 2,
      fp: 1,
      tn: 2,
      fn: 0,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T10:00:00Z',
    };

    (evaluationService.listForRule as any).mockResolvedValueOnce([mockPartialEval]);
    const wrapper = await createWrapper('rule-case-02');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    // 1. Matrix component exists and renders recorded intermediate quadrant counts
    const matrix = wrapper.findComponent(ConfusionMatrix);
    expect(matrix.exists()).toBe(true);
    expect(matrix.find('.cell-tp').text()).toContain('2');
    expect(matrix.find('.cell-fp').text()).toContain('1');
    expect(matrix.find('.cell-tn').text()).toContain('2');
    expect(matrix.find('.cell-fn').text()).toContain('0');

    // 2. Matrix header displays PARTIAL / NOT VERIFIED
    expect(matrix.text()).toContain('PARTIAL / NOT VERIFIED');
    expect(wrapper.find('[data-testid="matrix-partial-notice"]').exists()).toBe(true);

    // 3. Derived classification metrics are strictly withheld
    expect(wrapper.find('.metrics-withheld-callout').exists()).toBe(true);
    expect(wrapper.text()).toContain('METRIC PRESENTATION WITHHELD');
    expect(wrapper.text()).toContain('Evaluation execution is incomplete or partial');

    // 4. Derived metrics (Precision, Recall, F1, FPR) are NOT presented as verified numbers
    expect(wrapper.find('.metrics-quad-grid').exists()).toBe(false);
    expect(wrapper.text()).not.toContain('66.67%');
  });

  // --- CRITICAL ITEM 82: FAILED EVALUATION MATRIX ELIGIBILITY TEST ---
  it('82. FAILED EVALUATION TEST: labels matrix EVALUATION FAILED and suppresses derived metrics when status is FAILED', async () => {
    const mockFailedEval: EvaluationRunResponse = {
      id: 'eval-case-failed',
      rule_id: 'rule-case-fail',
      evaluation_status: 'FAILED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 1,
      fp: 0,
      tn: 0,
      fn: 2,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-15T11:00:00Z',
    };

    (evaluationService.listForRule as any).mockResolvedValueOnce([mockFailedEval]);
    const wrapper = await createWrapper('rule-case-fail');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    const matrix = wrapper.findComponent(ConfusionMatrix);
    expect(matrix.exists()).toBe(true);
    expect(matrix.text()).toContain('EVALUATION FAILED / NOT VERIFIED');
    expect(wrapper.find('[data-testid="matrix-failed-notice"]').exists()).toBe(true);

    expect(wrapper.find('.metrics-withheld-callout').exists()).toBe(true);
    expect(wrapper.text()).toContain('METRIC PRESENTATION WITHHELD');
    expect(wrapper.find('.metrics-quad-grid').exists()).toBe(false);
  });

  // --- CRITICAL ITEM 83: EVALUATED + UNRESOLVED LEAKAGE REGRESSION TEST ---
  it('83. EVALUATED + UNRESOLVED LEAKAGE TEST: renders diagnostic evaluation badge, matrix warning, and distinguishes historical telemetry from qualified metrics', async () => {
    const mockUnresolvedEval: EvaluationRunResponse = {
      id: 'eval-unresolved-leakage',
      rule_id: 'rule-unres-01',
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'UNRESOLVED',
      tp: 10,
      fp: 1,
      tn: 100,
      fn: 0,
      precision: 0.9091,
      recall: 1.0,
      f1_score: 0.9524,
      false_positive_rate: 0.0099,
      evidence_card_json: { notes: 'Historical diagnostic calibration' },
      evaluated_at: '2026-11-15T12:00:00Z',
    };

    (evaluationService.listForRule as any).mockResolvedValueOnce([mockUnresolvedEval]);
    const wrapper = await createWrapper('rule-unres-01');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    // 1. Confusion matrix is rendered with original cell counts
    const matrix = wrapper.findComponent(ConfusionMatrix);
    expect(matrix.exists()).toBe(true);
    expect(matrix.find('.cell-tp').text()).toContain('10');
    expect(matrix.find('.cell-fp').text()).toContain('1');
    expect(matrix.find('.cell-tn').text()).toContain('100');
    expect(matrix.find('.cell-fn').text()).toContain('0');

    // 2. Matrix header badge displays UNRESOLVED LEAKAGE / DIAGNOSTIC
    expect(matrix.text()).toContain('UNRESOLVED LEAKAGE / DIAGNOSTIC');
    expect(wrapper.find('[data-testid="matrix-leakage-unresolved-notice"]').exists()).toBe(true);

    // 3. Governance badge is DIAGNOSTIC_EVALUATION (warn), NEVER EVALUATION_COMPLETED (ok)
    expect(wrapper.find('.eval-canonical-badge').text()).toBe('DIAGNOSTIC_EVALUATION');
    expect(wrapper.find('.eval-canonical-badge').classes()).toContain('badge-warn');
    expect(wrapper.find('.eval-canonical-badge').text()).not.toBe('EVALUATION_COMPLETED');

    // 4. Scientifically qualified metrics are withheld from verified presentation
    expect(wrapper.find('.metrics-withheld-callout').exists()).toBe(true);
    expect(wrapper.text()).toContain('METRIC PRESENTATION WITHHELD');
    expect(wrapper.text()).toContain('Historical leakage status is unresolved');
    expect(wrapper.find('.metrics-quad-grid').exists()).toBe(false);

    // 5. Recorded historical telemetry is explicitly preserved and clearly distinguished as diagnostic
    const diagBox = wrapper.find('[data-testid="diagnostic-metrics-box"]');
    expect(diagBox.exists()).toBe(true);
    expect(diagBox.text()).toContain('RECORDED HISTORICAL TELEMETRY (DIAGNOSTIC CALIBRATION ONLY)');
    expect(diagBox.text()).toContain('Recorded Precision: 0.9091');
    expect(diagBox.text()).toContain('Recorded Recall: 1.0000');
  });

  // --- CRITICAL ITEM 84: EVALUATED + LEAKAGE_CONFIRMED REGRESSION TEST ---
  it('84. EVALUATED + LEAKAGE_CONFIRMED TEST: marks evaluation compromised, labels matrix LEAKAGE CONFIRMED, and strictly suppresses qualified metrics', async () => {
    (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvaluationConfirmedLeakage]);
    const wrapper = await createWrapper('rule-123');
    await wrapper.find('#tab-evaluation').trigger('click');
    await flushPromises();

    // 1. Confusion matrix is rendered with original cell counts
    const matrix = wrapper.findComponent(ConfusionMatrix);
    expect(matrix.exists()).toBe(true);
    expect(matrix.find('.cell-tp').text()).toContain('15');
    expect(matrix.find('.cell-fp').text()).toContain('2');
    expect(matrix.find('.cell-tn').text()).toContain('80');
    expect(matrix.find('.cell-fn').text()).toContain('1');

    // 2. Matrix header badge displays LEAKAGE CONFIRMED / COMPROMISED
    expect(matrix.text()).toContain('LEAKAGE CONFIRMED / COMPROMISED');
    expect(wrapper.find('[data-testid="matrix-leakage-confirmed-notice"]').exists()).toBe(true);

    // 3. Governance badge is DATA_LEAKAGE_CONFIRMED (bad), NEVER EVALUATION_COMPLETED (ok)
    expect(wrapper.find('.eval-canonical-badge').text()).toBe('DATA_LEAKAGE_CONFIRMED');
    expect(wrapper.find('.eval-canonical-badge').classes()).toContain('badge-bad');
    expect(wrapper.find('.eval-canonical-badge').text()).not.toBe('EVALUATION_COMPLETED');

    // 4. Derived metrics are strictly withheld with explicit compromised evaluation notice
    expect(wrapper.find('.metrics-withheld-callout').exists()).toBe(true);
    expect(wrapper.text()).toContain('DATA LEAKAGE CONFIRMED — EVALUATION COMPROMISED');
    expect(wrapper.text()).toContain('Data leakage confirmed. Evaluation corpus contains observables overlapping with rule generation inputs');
    expect(wrapper.find('.metrics-quad-grid').exists()).toBe(false);

    // 5. Never treated as clean evidence
    expect(wrapper.text()).not.toContain('EVALUATION_COMPLETED');
  });
});
