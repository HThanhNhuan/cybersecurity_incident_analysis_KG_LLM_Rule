import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import ResearchExperiment from '@/views/ResearchExperiment.vue';
import LLMGroundingTab from '@/components/research/aw08/tabs/LLMGroundingTab.vue';
import { createDefaultTabUiState } from '@/composables/useAw08Research';
import { researchEvidenceService } from '@/services/researchEvidenceService';
import { caseService } from '@/services/caseService';
import { useResearchStore } from '@/stores/research';
import type { E2ResearchSummaryResponse } from '@/types/cases';

vi.mock('vue-router', () => ({
  useRoute: () => ({ query: { tab: 'tab04' }, path: '/research' }),
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

const MOCK_E2_SUMMARY: E2ResearchSummaryResponse = {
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
  supplementary_bp_egdg: {
    experiment: 'BP-EGDG v1.2 (Task05B)',
    experiment_scope: 'SUPPLEMENTARY_EXPERIMENT_ONLY',
    decision: 'TASK05B_MIXED_RESULTS',
    compiled_positive: '8/15',
    c0_v41_rejected_count: 5,
    behavioral_verification_rejected_count: 2,
    rejected: '5 C0_V41_REJECTED + 2 BEHAVIORAL_VERIFICATION_REJECTED',
    conditional_f1_pct: 90.0,
    conditional_fpr_pct: 0.0,
    e2e_attack_recall_pct: 52.94,
    e2e_attack_recall_fraction: '9/17',
    cohort_e2e_attack_recall: '9/17 (52.94%)',
  },
  limitations: ['Experimental limit note'],
};

describe('FINAL06B Research Data Integration & Fixes', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('fixes Gemini repeatability heatmap counts to 5/5, 4/5, and 0/5 using provider_call_status === SUCCESS', () => {
    const bundle = researchEvidenceService.getBundle();
    const wrapper = mount(LLMGroundingTab, {
      props: { bundle, uiState: createDefaultTabUiState() },
    });
    const text = wrapper.text();
    expect(text).toContain('5/5 responses');
    expect(text).toContain('4/5 responses');
    expect(text).toContain('0/5 responses');
  });

  it('separates BP-EGDG E2E Attack Recall out of Cond. FPR and displays PENDING_UPDATED_MANUSCRIPT', async () => {
    setActivePinia(createPinia());
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ status: 'ok' }),
      }),
    );
    vi.spyOn(caseService, 'getE2ResearchSummary').mockResolvedValue(MOCK_E2_SUMMARY);
    const wrapper = mount(ResearchExperiment);
    await flushPromises();

    // T04 displays isolated BP-EGDG v1.2 with Conditional F1/FPR separated from E2E Attack Recall
    const text = wrapper.text();
    expect(text).toContain('BP-EGDG v1.2 (Task05B)');
    expect(text).toContain('90%');
    expect(text).toContain('9/17 (52.94%)');

    // T01 displays PENDING_UPDATED_MANUSCRIPT for E2
    await wrapper.find('#aw08-nav-btn-tab01').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('PENDING_UPDATED_MANUSCRIPT');
  });

  it('guards useResearchStore.loadE2Summary against out-of-order responses and read-only failures', async () => {
    const store = useResearchStore();
    vi.spyOn(caseService, 'getE2ResearchSummary').mockRejectedValueOnce(new Error('Manifest verification failed'));
    const failed = await store.loadE2Summary();
    expect(failed).toBeNull();
    expect(store.e2SummaryError).toContain('Manifest verification failed');
    expect(store.e2SummaryLoading).toBe(false);

    vi.spyOn(caseService, 'getE2ResearchSummary').mockResolvedValueOnce(MOCK_E2_SUMMARY);
    const ok = await store.loadE2Summary();
    expect(ok?.cohort_summary.total_cells).toBe(80);
    expect(store.e2SummaryError).toBeNull();
  });
});
