import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { ApiError } from '@/api/client';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { ruleService } from '@/services/ruleService';
import type { FrozenE2CaseDetail, FrozenE2CaseSummary } from '@/types/cases';

const MANIFEST_SHA = 'a1b2c3d4e5f60708091011121314151617181920212223242526272829303132';

const E2_CASES: FrozenE2CaseSummary[] = [
  {
    case_id: 'pub_05_splunk_schtasks',
    case_role: 'POSITIVE_CASE',
    title: 'Schtasks Persistence Creation Variants',
    logsource_category: 'process_creation',
    platform: 'Windows',
    incident_logsource: 'process_creation',
    required_logsource: 'process_creation',
    compiled_logsource: 'process_creation',
    overall_status: 'SUCCEEDED',
    compiled: true,
    provisional_alignment: 'PARTIAL',
    provisional_scope: 'OVERLY_BROAD',
    sied_tp_fp_tn_fn: '1/0/2/0',
    manifest_sha256: MANIFEST_SHA,
    methodology_version: 'task03j_e2_brgdg_v1',
    execution_mode: 'FROZEN_E2_RESEARCH_REPLAY',
    projected_run_id: '7b1fb40e-1286-5f43-8878-08acd7ea3bd6',
    projected_rule_id: '5d9219d5-b8cc-5908-87b8-61db5d881c3b',
    limitations: ['Frozen E2 research replay does not perform live LLM inference.'],
  },
  {
    case_id: 'pub_04_otrf_psh_httplistener',
    case_role: 'POSITIVE_CASE',
    title: 'PowerShell HttpListener',
    logsource_category: 'powershell',
    platform: 'Windows',
    incident_logsource: 'powershell',
    required_logsource: 'powershell',
    compiled_logsource: null,
    overall_status: 'DETERMINISTIC_PREFLIGHT_ABSTENTION',
    compiled: false,
    provisional_alignment: 'DETERMINISTIC_PREFLIGHT_ABSTENTION',
    provisional_scope: 'NOT_APPLICABLE',
    sied_tp_fp_tn_fn: 'NON_DETERMINATE_ONLY',
    manifest_sha256: MANIFEST_SHA,
    methodology_version: 'task03j_e2_brgdg_v1',
    execution_mode: 'FROZEN_E2_RESEARCH_REPLAY',
    projected_run_id: null,
    projected_rule_id: null,
    limitations: ['Frozen E2 research replay does not perform live LLM inference.'],
  },
];

function makeDetail(summary: FrozenE2CaseSummary): FrozenE2CaseDetail {
  return {
    ...summary,
    abstained: !summary.compiled,
    abstention_reason: !summary.compiled ? 'DETERMINISTIC_PREFLIGHT_ABSTENTION' : null,
    manifest_verified: true,
    sied_events: summary.compiled
      ? [
          { event_uid: 'PUB05_EVAL_01', final_label: 'ATTACK', final_variant_kind: 'UNSEEN_POSITIVE_VARIANT', replay_status: 'MATCH', reconciled_outcome: 'TP' },
        ]
      : [],
    observed_facts: [{ observation_id: 'obs-pub05_gen_01', Image: 'schtasks.exe' }],
    reference_guidance: [],
    graph_evidence: summary.compiled ? [{ triple_id: 'kg-1' }, { triple_id: 'kg-2' }] : [],
    llm_cited_graph_evidence_ids: [],
    requirements: [{ requirement_id: 'REQ_01', role: 'ACTOR' }],
    canonical_candidates: summary.compiled ? [{ candidate_id: 'can_1' }] : [],
    requirement_to_candidate_support: {},
    extraction_completeness_status: 'COMPLETE',
    provider_model: 'gpt-oss:20b',
    dispatch_action: summary.compiled ? 'NEW_LIVE_REQUEST' : 'DETERMINISTIC_PREFLIGHT_ABSTENTION',
    response_recorded: summary.compiled,
    inference_latency_seconds: summary.compiled ? 42.1 : null,
    c0_accepted: summary.compiled ? true : null,
    behavioral_verification: null,
    final_spec_dict: null,
    sigma_yaml: summary.compiled ? 'title: Schtasks Persistence Creation Variants\nlevel: informational\n' : null,
    errors: [],
    artifact_hashes: { manifest_sha256: MANIFEST_SHA },
  };
}

describe('FINAL-05D-R3 Benchmark Case Detail Modal & E2 Lineage Repair', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('opens URL-backed modal with all 5 tabs, Prev/Next navigation, Escape close, and zero projection calls', async () => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/cases', component: AuthoritativeCasesView }],
    });
    await router.push('/cases');
    await router.isReady();

    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue(E2_CASES);
    vi.spyOn(caseService, 'getFrozenE2Detail').mockImplementation(async (id: string) => {
      const found = E2_CASES.find((c) => c.case_id === id) || E2_CASES[0];
      return makeDetail(found);
    });
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
    const openSpy = vi.spyOn(caseService, 'openFrozenE2');

    const wrapper = mount(AuthoritativeCasesView, {
      global: { plugins: [router] },
    });
    await flushPromises();

    // Open pub_05_splunk_schtasks modal via View Details
    await wrapper.find('[data-testid="inspect-e2-pub_05_splunk_schtasks"]').trigger('click');
    await flushPromises();

    expect(openSpy).not.toHaveBeenCalled();
    expect(router.currentRoute.value.query).toEqual({
      cohort: 'e2',
      case: 'pub_05_splunk_schtasks',
      tab: 'overview',
    });

    const getModal = () => document.body.querySelector('[data-testid="benchmark-case-modal"]') as HTMLElement | null;
    expect(getModal()).not.toBeNull();
    expect(getModal()!.textContent).toContain('Schtasks Persistence Creation Variants');
    expect(document.body.querySelector('[data-testid="modal-case-position"]')!.textContent).toContain('Case 1 of 2');
    expect((document.body.querySelector('[data-testid="modal-prev-case"]') as HTMLButtonElement).disabled).toBe(true);

    // Check all 5 tabs
    (document.body.querySelector('[data-testid="modal-tab-evidence"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('evidence');
    expect(getModal()!.textContent).toContain('Graph Evidence in Model Request');
    (document.body.querySelector('[data-testid="modal-tab-rule"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(getModal()!.textContent).toContain('Recorded historical experiment execution from frozen E2 M3 closure');
    (document.body.querySelector('[data-testid="modal-tab-evaluation"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(getModal()!.textContent).toContain('PUB05_EVAL_01');
    (document.body.querySelector('[data-testid="modal-tab-artifacts"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(getModal()!.textContent).toContain('VERIFIED_SHA256');

    // Next Case navigates to abstained pub_04_otrf_psh_httplistener
    (document.body.querySelector('[data-testid="modal-next-case"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(router.currentRoute.value.query.case).toBe('pub_04_otrf_psh_httplistener');
    expect(document.body.querySelector('[data-testid="modal-case-position"]')!.textContent).toContain('Case 2 of 2');
    expect((document.body.querySelector('[data-testid="modal-next-case"]') as HTMLButtonElement).disabled).toBe(true);
    (document.body.querySelector('[data-testid="modal-tab-evaluation"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(getModal()!.textContent).toContain('No determinate event outcomes');

    // Escape closes modal and preserves library behind it
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await flushPromises();
    expect(getModal()).toBeNull();
    expect(router.currentRoute.value.query.case).toBeUndefined();
    expect(wrapper.findAll('.e2-cohort-table tbody tr').length).toBe(2);
    wrapper.unmount();
  });

  it('resolves pub_05_splunk_schtasks E2 lineage as VERIFIED in activeInvestigation store while rejecting real contradictions', async () => {
    const store = useActiveInvestigationStore();

    vi.spyOn(caseService, 'getAuthoritative').mockRejectedValue(new ApiError(404, 'Not Found'));
    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue(E2_CASES);
    vi.spyOn(generationService, 'get').mockResolvedValue({
      id: '7b1fb40e-1286-5f43-8878-08acd7ea3bd6',
      ticket_id: '6f511dc5-dede-5522-94d5-976ff93250a8',
      ticket_business_id: 'E2-M3-PUB_05_SPLUNK_SCHTASKS',
      mode: 'FROZEN_E2_RESEARCH_REPLAY',
      status: 'SUCCEEDED',
      current_stage: 'RULE_READY',
      research_checkpoint: 'e944ef14ed95',
      authoritative_case_id: null,
      generation_architecture: 'task03j_e2_brgdg_v1',
      rule_id: '5d9219d5-b8cc-5908-87b8-61db5d881c3b',
      error_code: null,
      safe_error_message: null,
      started_at: '2026-12-09T03:52:27Z',
      completed_at: '2026-12-09T03:52:27Z',
      steps: [],
      evidence_snapshot: null,
      detection_specification: null,
    });
    vi.spyOn(ticketService, 'get').mockResolvedValue({
      id: '6f511dc5-dede-5522-94d5-976ff93250a8',
      ticket_id: 'E2-M3-PUB_05_SPLUNK_SCHTASKS',
      title: 'Schtasks Persistence Creation Variants',
      severity: 'HIGH',
      status: 'ENRICHED',
    } as any);
    vi.spyOn(ruleService, 'get').mockResolvedValue({
      id: '5d9219d5-b8cc-5908-87b8-61db5d881c3b',
      generation_run_id: '7b1fb40e-1286-5f43-8878-08acd7ea3bd6',
    } as any);

    store.setHints({
      caseId: 'pub_05_splunk_schtasks',
      runId: '7b1fb40e-1286-5f43-8878-08acd7ea3bd6',
    });
    const status = await store.verify();
    expect(status).toBe('VERIFIED');
    expect(store.facts.caseTitle).toBe('Schtasks Persistence Creation Variants');

    // Genuine contradiction: mismatched runId for pub_05_splunk_schtasks must remain INVALID
    store.setHints({
      caseId: 'pub_05_splunk_schtasks',
      runId: '00000000-0000-4000-8000-000000000000',
    });
    const badStatus = await store.verify();
    expect(badStatus).toBe('INVALID');
  });
});
