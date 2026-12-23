import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import ResearchExperiment from '@/views/ResearchExperiment.vue';
import { caseService } from '@/services/caseService';
import { useResearchStore } from '@/stores/research';
import type { E2ResearchSummaryResponse } from '@/types/cases';

const mockReplace = vi.fn();
let currentTabQuery = 'tab01';

vi.mock('vue-router', () => ({
  useRoute: () => ({ query: { tab: currentTabQuery }, path: '/research' }),
  useRouter: () => ({ replace: mockReplace, push: vi.fn() }),
}));

const FULL_E2_MOCK: E2ResearchSummaryResponse = {
  research_decision: 'RETAIN_E2_WITH_EXPLICIT_LIMITS',
  methodology_version: 'task03j_e2_brgdg_v1',
  manifest_sha256: 'e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127',
  research_identity: {
    methodology_version: 'task03j_e2_brgdg_v1',
    research_decision: 'RETAIN_E2_WITH_EXPLICIT_LIMITS',
    manifest_sha256: 'e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127',
    manifest_verified: true,
    manuscript_reconciliation_status: 'PENDING_UPDATED_MANUSCRIPT',
    historical_manuscript_scope: 'ThesisTemplate (2).docx (Rev 292) covers historical C01/AW-08 experiments only',
    task05c_status: 'DEFERRED',
  },
  cohort_summary: {
    total_cases: 16,
    positive_cases: 15,
    control_cases: 1,
    configs_count: 5,
    total_cells: 80,
    deterministic_cells: 32,
    llm_cells: 48,
    compiled_rule_instances_total: 57,
    total_evaluation_ledger_rows: 285,
  },
  m3_highlights: {
    compiled_positive: 13,
    total_positive: 15,
    abstained_total: 3,
    structural_coverage: '10/15',
    provisional_core_alignment: '6/15',
    provisional_full_completeness: '3/15',
    provisional_partial_completeness: '10/15',
    provisional_scope_breakdown: { appropriate: 3, overly_broad: 8, overly_narrow: 2 },
    provisional_status: 'PENDING_RESEARCHER_REVIEW',
    cohort_e2e_attack_recall: '11/17 (64.71%)',
    kg_compiled_provenance: { flat_only: 23, both: 12, graph_only: 0 },
  },
  llm_closure_accounting: {
    total_llm_cells: 48,
    response_backed_cells: 39,
    new_live_requests: 37,
    reused_identical_batch_responses: 2,
    deterministic_abstention_cells: 9,
    unique_persisted_responses: 37,
    migrated_e1_responses: 10,
    newly_executed_e2_responses: 27,
    total_inference_latency_seconds: 10200.622,
    mean_latency_seconds: 275.692,
    median_latency_seconds: 268.593,
    total_prompt_tokens: 161634,
    total_output_tokens: 64261,
    total_tokens: 225895,
    cost_source: 'FINAL01_COMPUTATIONAL_COST.json',
  },
  comparative_configs: [
    {
      config: 'M3',
      total_events: 57,
      determinate_events: 36,
      compiled_positive: 13,
      total_positive: 15,
      structural_coverage_count: 10,
      compilation_rate_pct: 86.67,
      tp: 11,
      fp: 2,
      tn: 19,
      fn: 4,
      conditional_precision_pct: 84.62,
      conditional_recall_pct: 73.33,
      conditional_f1_pct: 78.57,
      conditional_fpr_pct: 9.52,
      e2e_attack_recall_pct: 64.71,
      e2e_attack_recall_fraction: '11/17',
      positive_attack_events_total: 17,
      compiled_rules: 13,
      abstained_cells: 3,
      provisional_full: 3,
      provisional_core_aligned_csv: 6,
    },
  ],
  case_config_matrix: [
    {
      case_id: 'pub_01_otrf_bitsadmin_download',
      ticket_title: 'BITSAdmin Remote File Transfer Execution',
      logsource_category: 'process_creation',
      case_role: 'POSITIVE_CASE',
      config: 'M3',
      batch_id: 'batch_02',
      overall_status: 'SUCCEEDED',
      terminal_outcome: 'COMPILED_STRUCTURALLY_COVERED',
      compiled_sigma: true,
      structural_coverage: true,
      behavioral_alignment_provisional: 'PARTIAL',
      detection_scope_provisional: 'OVERLY_BROAD',
      sied_total_events: 4,
      sied_determinate_events: 4,
      sied_tp: 2,
      sied_fp: 0,
      sied_tn: 2,
      sied_fn: 0,
    },
  ],
  kg_contribution: {
    provenance_by_config: [
      { config: 'M3', retrieved_graph_refs_total: 10, cand_flat_only: 20, cand_both: 15, cand_graph_only: 0, compiled_total: 35, comp_flat_only: 23, comp_both: 12, comp_graph_only: 0 },
    ],
    paired_kg_comparisons: [
      { pair: 'D-G_vs_D-A', cases_compared: 16, both_succeeded: 12, identical_normalized_dnf: 12, tp_diff_sum: 0, fp_diff_sum: 0 },
    ],
    paired_llm_comparisons: [
      { pair: 'D-G_vs_M3', cases_compared: 16, both_succeeded: 12, identical_normalized_dnf: 10, tp_diff_llm_minus_det: 0, fp_diff_llm_minus_det: 0 },
    ],
    paired_logic_reconciliation_notes: [],
  },
  benign_robustness: {
    population_scope: 'SEPARATE_E2_BENIGN_ROBUSTNESS_POPULATION',
    note: 'Separate benign robustness fixture.',
    by_config: [
      { config: 'M3', population: 'SEPARATE_E2_BENIGN_ROBUSTNESS', evaluated_events: 8, fp: 3, tn: 5, fpr_pct: 37.5 },
      { config: 'M2_B', population: 'SEPARATE_E2_BENIGN_ROBUSTNESS', evaluated_events: 4, fp: 2, tn: 2, fpr_pct: 50.0 },
    ],
  },
  supplementary_bp_egdg: {
    experiment: 'BP-EGDG v1.2 (Task05B)',
    experiment_scope: 'SUPPLEMENTARY_EXPERIMENT_ONLY',
    decision: 'TASK05B_MIXED_RESULTS',
    compiled_positive: '8/15',
    c0_v41_rejected_count: 5,
    behavioral_verification_rejected_count: 2,
    rejected: '5 C0_V41_REJECTED + 2 BEHAVIORAL_VERIFICATION_REJECTED',
    tp: 9,
    fp: 0,
    tn: 11,
    fn: 2,
    conditional_f1_pct: 90.0,
    conditional_fpr_pct: 0.0,
    e2e_attack_recall_pct: 52.94,
    e2e_attack_recall_fraction: '9/17',
    cohort_e2e_attack_recall: '9/17 (52.94%)',
    benign_robustness: { fp: 3, tn: 7, evaluated: 10, fpr_pct: 30.0 },
  },
  artifact_integrity: {
    manifest_path: 'docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json',
    manifest_sha256: 'e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127',
    expected_manifest_sha256: 'e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127',
    manifest_verified: true,
    artifact_registry: [
      { artifact_id: 'task03j_e2_manifest', path: 'manifest.json', role: 'Primary manifest', integrity_status: 'VERIFIED_SHA256', actual_sha256: 'e944', expected_sha256: 'e944' },
      { artifact_id: 'final01_285_event_ledger', path: 'ledger.csv', role: 'SIED ledger', integrity_status: 'DIGEST_COMPUTED_ONLY', actual_sha256: 'abcd', expected_sha256: null },
    ],
  },
  metric_provenance: [
    {
      metric_id: 'm3_conditional_f1',
      label: 'M3 Conditional F1',
      value: 78.57,
      numerator: 22,
      denominator: 28,
      counting_unit: 'determinate SIED events',
      population: 'SIED Determinate Events',
      configuration: 'M3',
      eligibility: 'DETERMINATE_SIED_ONLY',
      source_artifact: 'FINAL01_285_EVENT_LEDGER.csv',
      derivation_method: 'Unrounded 2*P*R/(P+R)',
      integrity_status: 'DIGEST_COMPUTED_ONLY',
    },
  ],
  limitations: ['16-case cohort was exposed during development.'],
};

describe('FINAL06C E2-First Research Experiment Redesign', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    currentTabQuery = 'tab01';
    vi.restoreAllMocks();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({ status: 'ok' }) }));
    vi.spyOn(caseService, 'getE2ResearchSummary').mockResolvedValue(FULL_E2_MOCK);
    vi.spyOn(caseService, 'getFrozenE2Detail').mockResolvedValue({
      case_id: 'pub_01_otrf_bitsadmin_download',
      overall_status: 'SUCCEEDED',
      c0_accepted: true,
      observed_facts: [{ id: 'OBS-1' }],
      requirements: [{ id: 'REQ_01' }],
      canonical_candidates: [{ id: 'C01' }],
      behavioral_verification: { behavioral_status: 'BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE' },
    } as never);
  });

  it('renders E2-first T01 through T06 tabs with accurate source-backed content', async () => {
    const wrapper = mount(ResearchExperiment);
    await flushPromises();

    // T01 + D1 E2 header
    expect(wrapper.text()).toContain('PRIMARY E2 METHODOLOGY (task03j_e2_brgdg_v1)');
    expect(wrapper.text()).toContain('80 Total Cells');
    expect(wrapper.text()).toContain('PENDING_UPDATED_MANUSCRIPT');

    // T02 + D2 legend & direction
    await wrapper.find('#aw08-nav-btn-tab02').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Compiled Predicate Provenance');
    expect(wrapper.text()).toContain('TP Diff (A − B, Cohort)');
    expect(wrapper.text()).toContain('D-G_vs_D-A');

    // T03 + D3 behavioral_status
    await wrapper.find('#aw08-nav-btn-tab03').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('E2 Closure Inference Accounting');
    expect(wrapper.text()).toContain('BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE');
    expect(wrapper.text()).toContain('All 37 unique responses (not M3-only)');

    // T04 + interactive matrix cell inspector
    await wrapper.find('#aw08-nav-btn-tab04').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Case × Configuration Matrix');
    expect(wrapper.text()).toContain('BP-EGDG v1.2 (Task05B)');
    await wrapper.findAll('.e2-cell-btn')[4].trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Cell Inspector: pub_01_otrf_bitsadmin_download · M3');

    // T05 + D5 13-rule semantic denominators & TP/FN, FP/TN confusion matrix
    await wrapper.find('#aw08-nav-btn-tab05').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('3/13');
    expect(wrapper.text()).toContain('10/13');
    expect(wrapper.text()).toContain('8/13');
    expect(wrapper.text()).toContain('2/13');
    expect(wrapper.text()).toContain('Predicted Positive');
    expect(wrapper.text()).toContain('Actual Positive');
    expect(wrapper.text()).toContain('SIED Detection Evaluation (M3)');
    expect(wrapper.text()).toContain('Separate E2 Benign Robustness Population');

    // T06
    await wrapper.find('#aw08-nav-btn-tab06').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('VERIFIED_SHA256');
    expect(wrapper.text()).toContain('DIGEST_COMPUTED_ONLY');
  });

  it('clears stale e2Summary on failed refresh and ignores out-of-order overlapping responses', async () => {
    const store = useResearchStore();
    await store.loadE2Summary();
    expect(store.e2SummaryStatus).toBe('ready');
    expect(store.e2Summary).not.toBeNull();

    // Failed refresh must clear stale e2Summary so stale data is never presented as verified
    vi.spyOn(caseService, 'getE2ResearchSummary').mockRejectedValueOnce(new Error('Manifest integrity mismatch'));
    await store.loadE2Summary();
    expect(store.e2Summary).toBeNull();
    expect(store.e2SummaryStatus).toBe('integrity_failed');

    // Overlapping requests: first request resolves slower with stale decision, second resolves faster with latest
    let resolveFirst!: (val: E2ResearchSummaryResponse) => void;
    const firstPromise = new Promise<E2ResearchSummaryResponse>((r) => {
      resolveFirst = r;
    });
    vi.spyOn(caseService, 'getE2ResearchSummary')
      .mockReturnValueOnce(firstPromise)
      .mockResolvedValueOnce(FULL_E2_MOCK);

    const p1 = store.loadE2Summary();
    const p2 = store.loadE2Summary();
    await p2;
    resolveFirst({ ...FULL_E2_MOCK, research_decision: 'STALE_DECISION' });
    await p1;

    expect(store.e2Summary?.research_decision).toBe('RETAIN_E2_WITH_EXPLICIT_LIMITS');
  });
});
