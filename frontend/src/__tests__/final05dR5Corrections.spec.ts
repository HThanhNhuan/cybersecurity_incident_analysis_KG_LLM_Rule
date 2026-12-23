import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';
import BenchmarkCaseDetailModal from '@/components/cases/BenchmarkCaseDetailModal.vue';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { caseService } from '@/services/caseService';
import type { FrozenE2CaseDetail, FrozenE2CaseSummary } from '@/types/cases';

const MANIFEST_SHA = 'a1b2c3d4e5f60708091011121314151617181920212223242526272829303132';

function makeBaseDetail(condition: string): FrozenE2CaseDetail {
  return {
    case_id: 'pub_01_otrf_bitsadmin_download',
    case_role: 'POSITIVE_CASE',
    title: 'BITSAdmin Remote File Transfer Execution',
    logsource_category: 'process_creation',
    platform: 'Windows',
    incident_logsource: 'process_creation',
    required_logsource: 'process_creation',
    compiled_logsource: 'process_creation',
    overall_status: 'SUCCEEDED',
    compiled: true,
    abstained: false,
    manifest_verified: true,
    provisional_alignment: 'PARTIAL',
    provisional_scope: 'OVERLY_BROAD',
    sied_tp_fp_tn_fn: '0/0/1/0',
    manifest_sha256: MANIFEST_SHA,
    methodology_version: 'task03j_e2_brgdg_v1',
    execution_mode: 'FROZEN_E2_RESEARCH_REPLAY',
    projected_run_id: null,
    projected_rule_id: null,
    limitations: [],
    observed_facts: [],
    reference_guidance: [],
    graph_evidence: [],
    llm_cited_graph_evidence_ids: [],
    requirements: [
      {
        requirement_id: 'REQ_01',
        role: 'ACTOR',
        modality: 'GLOBAL_REQUIRED',
        source_text_span: 'bitsadmin.exe',
        expected_telemetry_semantics: 'process_creation:Image:endswith_or_contains:bitsadmin.exe',
        observed_evidence_refs: ['obs-pub01_gen_01'],
      },
    ],
    canonical_candidates: [
      {
        canonical_candidate_id: 'canon_8d044049d917',
        representative_candidate_id: 'beh_c08e9e1ae3e4',
        original_candidate_ids: ['beh_c08e9e1ae3e4'],
        field: 'Image',
        operator: 'endswith',
        value: '\\bitsadmin.exe',
        has_graph_support: true,
        supporting_reference_ids: ['analytic:AN0274'],
      },
      {
        canonical_candidate_id: 'canon_47b1e8bc79a3',
        representative_candidate_id: 'beh_5ee13671cbd1',
        original_candidate_ids: ['beh_5ee13671cbd1'],
        field: 'ParentImage',
        operator: 'endswith',
        value: '\\cmd.exe',
        has_graph_support: false,
        supporting_reference_ids: [],
      },
    ],
    candidate_alias_to_id: { C03: 'beh_c08e9e1ae3e4', C01: 'beh_5ee13671cbd1' },
    candidate_id_to_alias: { beh_c08e9e1ae3e4: 'C03', beh_5ee13671cbd1: 'C01' },
    model_selected_aliases: ['C03'],
    model_selected_original_ids: ['beh_c08e9e1ae3e4'],
    model_selected_canonical_ids: ['canon_8d044049d917'],
    compiled_canonical_ids: ['canon_8d044049d917'],
    requirement_to_candidate_support: [
      {
        requirement_id: 'REQ_01',
        role: 'ACTOR',
        modality: 'GLOBAL_REQUIRED',
        candidate_aliases: ['C03'],
        support_classification: 'SUPPORTED',
        parent_path_only_candidates: [],
      },
    ],
    provider_model: 'gpt-oss:20b',
    dispatch_action: 'NEW_LIVE_REQUEST',
    response_recorded: true,
    inference_latency_seconds: 12.5,
    c0_accepted: true,
    behavioral_verification: { behavioral_status: 'BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE' },
    final_spec_dict: {
      selection_conditions: [
        { selection_id: 'A', field: 'Image', operator: 'endswith', value: '\\bitsadmin.exe' },
        { selection_id: 'B', field: 'CommandLine', operator: 'contains', value: 'transfer' },
        { selection_id: 'C', field: 'ParentImage', operator: 'endswith', value: '\\cmd.exe' },
      ],
      condition,
    },
    sigma_yaml: 'title: Test\nstatus: experimental\nlevel: informational\n',
    errors: [],
    sied_events: [],
    artifacts: [
      { artifact_id: 'manifest', name: 'E2 Closure Execution Manifest', artifact_type: 'MANIFEST_JSON', available: true, sha256: MANIFEST_SHA, integrity_status: 'VERIFIED_SHA256' },
      { artifact_id: 'selection_response', name: 'Recorded Model Response', artifact_type: 'MODEL_RESPONSE_JSON', available: true, sha256: 'resp1234', integrity_status: 'RESPONSE_CONTENT_VERIFIED' },
      { artifact_id: 'closure_checkpoint', name: 'M3 Execution Checkpoint', artifact_type: 'CHECKPOINT_JSON', available: true, sha256: 'ckpt1234', integrity_status: 'IDENTITY_VERIFIED' },
    ],
    artifact_hashes: { manifest_sha256: MANIFEST_SHA, response_sha256: 'resp1234', checkpoint_sha256: 'ckpt1234' },
  };
}

describe('FINAL05D-R5 Modal Corrections: Candidate Identity, Boolean AST, Integrity & Isolation', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('resolves candidate aliases, separates model selection from compilation, renders structured mappings, and preserves activeInvestigation isolation', async () => {
    const activeStore = useActiveInvestigationStore();
    expect(activeStore.resolution).toBe('UNRESOLVED');

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/cases', component: AuthoritativeCasesView }],
    });
    await router.push('/cases');
    await router.isReady();

    const summary: FrozenE2CaseSummary = makeBaseDetail('A and B');
    vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue([summary]);
    vi.spyOn(caseService, 'getFrozenE2Detail').mockResolvedValue(makeBaseDetail('A and B'));
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

    const wrapper = mount(AuthoritativeCasesView, { global: { plugins: [router] } });
    await flushPromises();

    await wrapper.find('[data-testid="inspect-e2-pub_01_otrf_bitsadmin_download"]').trigger('click');
    await flushPromises();

    const modal = document.body.querySelector('[data-testid="benchmark-case-modal"]') as HTMLElement;
    (document.body.querySelector('[data-testid="modal-tab-evidence"]') as HTMLButtonElement).click();
    await flushPromises();

    // Candidate Identity & Mapping Verification
    expect(modal.textContent).toContain('Alias: C03');
    expect(modal.textContent).toContain('Selected by Historical Model');
    expect(modal.textContent).toContain('Compiled Predicate');
    expect(modal.textContent).toContain('Not Selected by Model');
    expect(modal.textContent).toContain('SUPPORTED');
    expect(modal.textContent).toContain('Image endswith \\bitsadmin.exe');

    // Artifacts Tab: distinct verification statuses & Inspect Extracted Summary label
    (document.body.querySelector('[data-testid="modal-tab-artifacts"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(modal.textContent).toContain('RESPONSE_CONTENT_VERIFIED');
    expect(modal.textContent).toContain('IDENTITY_VERIFIED');
    expect(modal.textContent).toContain('Inspect Extracted Summary');

    // Close modal -> activeInvestigationStore remains untouched UNRESOLVED
    (document.body.querySelector('[data-testid="modal-close-footer"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(activeStore.resolution).toBe('UNRESOLVED');
    wrapper.unmount();
  });

  it.each([
    ['A and B', 'Image endswith \\bitsadmin.exe AND CommandLine contains transfer'],
    ['A or B', 'Image endswith \\bitsadmin.exe OR CommandLine contains transfer'],
    ['(A and B) or C', '(Image endswith \\bitsadmin.exe AND CommandLine contains transfer) OR ParentImage endswith \\cmd.exe'],
    ['A and (B or C)', 'Image endswith \\bitsadmin.exe AND (CommandLine contains transfer OR ParentImage endswith \\cmd.exe)'],
  ])('renders exact Boolean AST grouping for "%s"', async (condExpr, expectedAstText) => {
    vi.spyOn(caseService, 'getFrozenE2Detail').mockResolvedValue(makeBaseDetail(condExpr));
    const wrapper = mount(BenchmarkCaseDetailModal, {
      props: {
        open: true,
        cohort: 'e2',
        caseId: 'pub_01_otrf_bitsadmin_download',
        activeTab: 'rule',
        e2Cases: [makeBaseDetail(condExpr)],
        legacyCases: [],
      },
    });
    await flushPromises();
    const astEl = document.body.querySelector('[data-testid="boolean-ast-expression"]');
    expect(astEl).not.toBeNull();
    expect(astEl!.textContent).toContain(expectedAstText);
    wrapper.unmount();
  });

  it('falls back safely without misleading diagram on unsupported condition "1 of selection*"', async () => {
    vi.spyOn(caseService, 'getFrozenE2Detail').mockResolvedValue(makeBaseDetail('1 of selection*'));
    const wrapper = mount(BenchmarkCaseDetailModal, {
      props: {
        open: true,
        cohort: 'e2',
        caseId: 'pub_01_otrf_bitsadmin_download',
        activeTab: 'rule',
        e2Cases: [makeBaseDetail('1 of selection*')],
        legacyCases: [],
      },
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="boolean-ast-expression"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="boolean-fallback-notice"]')).not.toBeNull();
    wrapper.unmount();
  });
});
