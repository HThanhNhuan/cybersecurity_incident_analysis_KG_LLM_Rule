import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';
import { caseService } from '@/services/caseService';
import type { AuthoritativeCaseSummary, AuthoritativeCaseDetail, FrozenE2CaseSummary, OpenFrozenCaseResponse } from '@/types/cases';

const MANIFEST_SHA = 'a1b2c3d4e5f60708091011121314151617181920212223242526272829303132';

function make16E2Cases(): FrozenE2CaseSummary[] {
  const cases: FrozenE2CaseSummary[] = [];
  for (let i = 1; i <= 13; i++) {
    const num = String(i).padStart(2, '0');
    cases.push({
      case_id: `e2_case_${num}`,
      case_role: 'POSITIVE',
      title: `E2 Threat Behavior Case ${num} — Process & CommandLine Detection`,
      logsource_category: 'process_creation',
      platform: 'Windows',
      description: `Synthetic E2 positive fixture ${num}`,
      incident_logsource: i % 2 === 0 ? 'powershell' : 'process_creation',
      required_logsource: 'process_creation',
      compiled_logsource: 'process_creation',
      overall_status: 'COMPILED',
      compiled: true,
      provisional_alignment: i <= 6 ? 'FULL' : 'PARTIAL',
      provisional_scope: i <= 3 ? 'APPROPRIATE' : 'OVERLY_BROAD',
      sied_tp_fp_tn_fn: i === 13 ? 'NON_DETERMINATE_ONLY' : `${i}/0/5/0`,
      manifest_sha256: MANIFEST_SHA,
      methodology_version: 'task03j_e2_brgdg_v1',
      execution_mode: 'FROZEN_E2_RESEARCH_REPLAY',
      projected_run_id: null,
      projected_rule_id: null,
      limitations: ['Frozen E2 research replay does not perform live LLM inference.'],
    });
  }
  // 2 Positive abstained cases
  for (let i = 14; i <= 15; i++) {
    cases.push({
      case_id: `e2_case_${i}`,
      case_role: 'POSITIVE',
      title: `E2 Abstained Positive Case ${i}`,
      logsource_category: 'network_connection',
      platform: 'Windows',
      incident_logsource: 'network_connection',
      required_logsource: 'network_connection',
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
    });
  }
  // 1 Negative Control abstained case
  cases.push({
    case_id: 'e2_control_16',
    case_role: 'CONTROL_CASE',
    title: 'Benign Administrative Control Case 16',
    logsource_category: 'process_creation',
    platform: 'Windows',
    incident_logsource: 'process_creation',
    required_logsource: 'process_creation',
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
  });
  return cases;
}

const LEGACY_CASES: AuthoritativeCaseSummary[] = [
  {
    case_id: 'case_01_powershell_encoded',
    ticket_id: 'TKT-01',
    title: 'Encoded PowerShell Execution',
    severity: 'HIGH',
    logical_rule_id: 'LR-WIN-PS-001',
    research_checkpoint: 'f38dd00',
    generation_run_id: 'run-leg-01',
    rule_id: 'rule-leg-01',
    generation_architecture: 'KG_ASSISTED',
    replay_status: 'PASS',
    evaluation_status: 'EVALUATED',
    cti_sources: ['ATT&CK T1059.001'],
  },
  {
    case_id: 'case_02_scheduled_task',
    ticket_id: 'TKT-02',
    title: 'Scheduled Task Persistence',
    severity: 'MEDIUM',
    logical_rule_id: 'LR-WIN-SCHTASKS-002',
    research_checkpoint: 'f38dd00',
    generation_run_id: 'run-leg-02',
    rule_id: 'rule-leg-02',
    generation_architecture: 'KG_ASSISTED',
    replay_status: 'PASS',
    evaluation_status: 'EVALUATED',
    cti_sources: ['ATT&CK T1053.005'],
  },
  {
    case_id: 'case_03_c2_network_connection',
    ticket_id: 'TKT-03',
    title: 'Network C2 Connection',
    severity: 'HIGH',
    logical_rule_id: 'LR-NET-C2-003',
    research_checkpoint: 'f38dd00',
    generation_run_id: 'run-leg-03',
    rule_id: 'rule-leg-03',
    generation_architecture: 'KG_ASSISTED',
    replay_status: 'PASS',
    evaluation_status: 'EVALUATED',
    cti_sources: ['ATT&CK T1071'],
  },
];

describe('FINAL-05D-R2 Benchmark Library Redesign (/cases)', () => {
  let router: ReturnType<typeof createRouter>;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/cases', component: AuthoritativeCasesView },
        { path: '/workspace', component: { template: '<div />' } },
        { path: '/generation-runs/:runId', component: { template: '<div />' } },
        { path: '/rules/:ruleId', component: { template: '<div />' } },
        { path: '/tickets', component: { template: '<div />' } },
      ],
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders all 16 E2 cases, cohort summary counts, valid SIED tuples, NON_DETERMINATE_ONLY, and Legacy tab isolation', async () => {
    const e2Fixture = make16E2Cases();
    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue(e2Fixture);
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue(LEGACY_CASES);
    vi.spyOn(caseService, 'getAuthoritative').mockResolvedValue({
      ...LEGACY_CASES[0],
      threat_behavior: 'Encoded PS',
      cti_sources: ['T1059.001'],
      known_scientific_limitations: [],
    } as AuthoritativeCaseDetail);

    await router.push('/cases');
    await router.isReady();
    const wrapper = mount(AuthoritativeCasesView, { global: { plugins: [router] } });
    await flushPromises();

    // Header & Cohort Tabs
    expect(wrapper.text()).toContain('Benchmark Library');
    expect(wrapper.text()).toContain('Explore reproducible cybersecurity research cases.');
    expect(wrapper.find('[data-testid="tab-e2-research"]').text()).toContain('16 Cases');
    expect(wrapper.find('[data-testid="tab-legacy-demo"]').text()).toContain('3 Cases');

    // Summary cards & table rows
    const rows = wrapper.findAll('.e2-cohort-table tbody tr');
    expect(rows.length).toBe(16);
    expect(wrapper.text()).toContain('13 / 16 cohort (13 / 15 positive)');
    expect(wrapper.text()).toContain('No determinate event outcomes');
    expect(wrapper.text()).not.toContain('0/0/0/0');
    expect(wrapper.text()).toContain('Manifest Digest Recorded');
    expect(wrapper.text()).not.toContain('Manifest Verified');

    // Switch to Legacy Frozen Demo tab
    await wrapper.find('[data-testid="tab-legacy-demo"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Historical APP-4.4D Demonstration Data (f38dd00)');
    expect(wrapper.findAll('.case-card').length).toBe(3);
  });

  it('supports search, outcome/role/logsource filters, empty filtered state, and reset', async () => {
    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue(make16E2Cases());
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

    await router.push('/cases');
    await router.isReady();
    const wrapper = mount(AuthoritativeCasesView, { global: { plugins: [router] } });
    await flushPromises();

    // Search for control case
    const searchInput = wrapper.find('input[aria-label="Search research cases"]');
    await searchInput.setValue('e2_control_16');
    expect(wrapper.findAll('.e2-cohort-table tbody tr').length).toBe(1);
    expect(wrapper.text()).toContain('Showing 1 of 16 research cases');

    // Incompatible outcome filter yields empty state
    await wrapper.find('select[aria-label="Filter by Generation Outcome"]').setValue('COMPILED');
    expect(wrapper.findAll('.e2-cohort-table tbody tr').length).toBe(0);
    expect(wrapper.text()).toContain('No Matching Research Cases');

    // Reset Filters restores all 16
    const resetBtn = wrapper.findAll('button').find((b) => b.text().includes('Reset Filters'));
    expect(resetBtn).toBeDefined();
    await resetBtn!.trigger('click');
    expect(wrapper.findAll('.e2-cohort-table tbody tr').length).toBe(16);
  });

  it('handles unknown role, missing fields, and non-abstained non-compiled status without fabricating abstention or positive role', async () => {
    const edgeFixture: FrozenE2CaseSummary[] = [
      {
        case_id: 'edge_unknown_role',
        case_role: 'UNCLASSIFIED_ROLE',
        title: 'Unknown Role Non-Compiled Case',
        logsource_category: 'dns_query',
        platform: null,
        description: null,
        incident_logsource: 'dns_query',
        required_logsource: null,
        compiled_logsource: null,
        overall_status: 'FAILED_VERIFICATION',
        compiled: false,
        provisional_alignment: 'NOT_RECORDED',
        provisional_scope: 'NOT_RECORDED',
        sied_tp_fp_tn_fn: 'NON_DETERMINATE_ONLY',
        manifest_sha256: MANIFEST_SHA,
        methodology_version: 'task03j_e2_brgdg_v1',
        execution_mode: 'FROZEN_E2_RESEARCH_REPLAY',
        projected_run_id: null,
        projected_rule_id: null,
        limitations: [],
      },
    ];
    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue(edgeFixture);
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

    await router.push('/cases');
    await router.isReady();
    const wrapper = mount(AuthoritativeCasesView, { global: { plugins: [router] } });
    await flushPromises();

    // Unknown role is NOT replaced with Positive; FAILED_VERIFICATION is NOT counted as Abstained
    const rowText = wrapper.find('.e2-cohort-table tbody tr').text();
    expect(rowText).toContain('UNCLASSIFIED_ROLE');
    expect(rowText).not.toContain('Positive');
    expect(rowText).toContain('Not Recorded');

    const summaryText = wrapper.find('.summary-cards-grid').text();
    expect(summaryText).toContain('Abstained Cases0');
  });

  it('opens read-only modal without projection and invokes openFrozenE2 only on explicit Open action', async () => {
    const e2Fixture = make16E2Cases();
    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue(e2Fixture);
    vi.spyOn(caseService, 'getFrozenE2Detail').mockResolvedValue({
      ...e2Fixture[0],
      abstained: false,
      manifest_verified: true,
      sied_events: [],
      observed_facts: [],
      reference_guidance: [],
      graph_evidence: [],
      llm_cited_graph_evidence_ids: [],
      requirements: [],
      canonical_candidates: [],
      requirement_to_candidate_support: {},
      response_recorded: true,
      errors: [],
      artifact_hashes: {},
    });
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
    const openSpy = vi.spyOn(caseService, 'openFrozenE2').mockResolvedValue({
      case_id: 'e2_case_01',
      generation_run: { id: 'proj-run-001', status: 'COMPLETED' },
      rule: null,
    } as unknown as OpenFrozenCaseResponse);

    await router.push('/cases');
    await router.isReady();
    const wrapper = mount(AuthoritativeCasesView, {
      global: { plugins: [router], stubs: { Teleport: true } },
    });
    await flushPromises();

    // Clicking View Details opens modal with zero projection calls and no Open projection button exists
    expect(wrapper.find('[data-testid="open-e2-e2_case_01"]').exists()).toBe(false);
    await wrapper.find('[data-testid="inspect-e2-e2_case_01"]').trigger('click');
    await flushPromises();
    expect(openSpy).not.toHaveBeenCalled();
    expect(wrapper.find('[data-testid="benchmark-case-modal"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="benchmark-case-modal"]').text()).toContain('e2_case_01');
    await wrapper.find('[data-testid="modal-close-footer"]').trigger('click');
  });

  it('displays error state cleanly when E2 fetch fails', async () => {
    vi.spyOn(caseService, 'listFrozenE2').mockRejectedValue(new Error('Backend E2 Unavailable'));
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

    await router.push('/cases');
    await router.isReady();
    const wrapper = mount(AuthoritativeCasesView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrapper.text()).toContain('Failed to Load E2 Research Cases');
    expect(wrapper.text()).toContain('Backend E2 Unavailable');
  });
});
