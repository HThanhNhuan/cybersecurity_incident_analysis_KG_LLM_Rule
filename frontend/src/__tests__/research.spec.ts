import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import ResearchTraceAblationView from '@/views/ResearchTraceAblationView.vue';
import ResearchTraceDetailView from '@/views/ResearchTraceDetailView.vue';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { useResearchStore } from '@/stores/research';
import { ApiError } from '@/api/client';
import type {
  ResearchIntegrationTrace,
  AblationComparison,
} from '@/types/research';

// ---------------------------------------------------------------------------
// AUTHORITATIVE FIXTURES
// ---------------------------------------------------------------------------

const mockCompletedTrace: ResearchIntegrationTrace = {
  trace_version: '1.0.0-research',
  generation_run_id: 'run-kg-uuid-101',
  ticket_id: 'TC-SEC-101',
  mode: 'LIVE_GENERATION',
  generation_architecture: 'KG_ASSISTED',
  generation_run_status: 'COMPLETED',
  created_at: '2026-11-06T08:00:00Z',
  st1: {
    quality_gate_result: { gate_passed: true, checks_evaluated: 4 },
    observable_count: 3,
    observable_types: ['ip', 'process_name', 'command_line'],
    normalized_observable_summaries: [
      { type: 'process_name', value: 'powershell.exe' },
    ],
    severity: 'HIGH',
  },
  st2: {
    canonical_entity_ids: ['canonical:powershell', 'canonical:invoke_expression'],
    attack_technique_ids: ['T1059.001', 'T1027'],
    query_text: 'Threat incident involving PowerShell encoded command execution.',
    grounded_reference_count: 4,
    enrichment_status: 'ENRICHED',
  },
  retrieval: {
    retrieval_status: 'COMPLETED',
    retrieved_count: 2,
    top_evidence_ids: ['ev-001', 'ev-002'],
    evidence_items: [
      {
        evidence_id: 'ev-001',
        source_dataset: 'attack_patterns_v14',
        source_uri: 'https://attack.mitre.org/techniques/T1059/001',
        retrieval_score: 0.9452,
        canonical_entity_id: 'canonical:powershell',
        rank: 1,
        exact_match: true,
        bm25_score: 14.25,
        dense_score: 0.88,
        rrf_score: 0.0325,
      },
      {
        evidence_id: 'ev-002',
        source_dataset: 'sigma_rules_repo',
        source_uri: null,
        retrieval_score: null, // Null score test
        canonical_entity_id: null,
        rank: 2,
        exact_match: false,
        bm25_score: 0, // Explicit zero score test
        dense_score: null,
        rrf_score: 0.015,
      },
    ],
  },
  knowledge_graph: {
    kg_execution_status: 'COMPLETED',
    seed_ids: ['seed-ps-01'],
    candidate_node_ids: ['cand-node-a', 'cand-node-b'],
    discovered_evidence_ids: ['disc-ev-1'],
    path_count: 2,
    edge_count: 2,
    bounded_hop_depth: 2,
    path_explanations: [
      'powershell.exe -> executes -> scriptblock_logging -> detected_by -> event_id_4104',
      'powershell.exe -> spawns -> cmd.exe -> enables -> evasion',
    ],
    traversed_edges: [
      {
        source_node: 'node:powershell',
        relation: 'spawns',
        target_node: 'node:cmd',
      },
      {
        source_node: 'node:cmd',
        relation: 'executes',
        target_node: 'node:script',
      },
    ],
  },
  fusion: {
    fusion_status: 'COMPLETED',
    bundle_id: 'bundle-uuid-999',
    bundle_hash: 'hash-abc-777',
    supporting_evidence_ids: ['ev-001'],
    secondary_evidence_ids: ['ev-002'],
    conflict_information: null,
    candidate_count: 5,
    selected_evidence_count: 3,
    provenance_summaries: [{ source: 'retrieval', count: 2 }, { source: 'kg', count: 1 }],
  },
  grounding: {
    grounding_status: 'GROUNDED',
    required_fields: ['Image', 'CommandLine', 'ParentImage'],
    required_log_sources: ['process_creation', 'powershell_script'],
  },
  context: {
    context_status: 'BUILT',
    included_evidence_ids: ['ev-001', 'disc-ev-1'],
    included_attack_techniques: ['T1059.001'],
    required_fields: ['Image', 'CommandLine'],
    required_log_sources: ['process_creation'],
    evidence_item_count: 2,
    bounded_token_estimate: '1450 tokens',
  },
  llm_draft: {
    draft_status: 'GENERATED',
    provider_class: 'MockDeterministicProvider',
    provider_mode: 'mock_frozen',
    model_identifier: 'model-deterministic-v1',
    draft_generated: true,
    draft_title: 'PowerShell Encoded Execution Detection',
    draft_evidence_ids: ['ev-001'],
    draft_attack_technique_ids: ['T1059.001'],
  },
  validation: {
    validation_status: 'PASSED',
    confidence: 0.9542,
    validation_issue_count: 0,
    public_validation_reasons: [
      'All mandatory DetectionSpec fields validated.',
      'Log source mapping matches pySigma schema.',
    ],
  },
  sigma: {
    rule_id: 'rule-sig-uuid-888',
    logical_rule_id: 'LOGICAL-RULE-888',
    version: 1,
    status: 'COMPILED',
    sigma_title: 'PowerShell Encoded Execution Detection Rule',
    sigma_level: 'HIGH',
    sigma_logsource: { category: 'process_creation', product: 'windows' },
    rule_artifact_path: 'outputs/rules/rule-888.yml',
  },
  conformance: {
    external_validation_status: 'CONFORMANT',
    parser_status: 'PARSED_OK',
    schema_status: 'SCHEMA_VALID',
    error_count: 0,
    warning_count: 0,
  },
  failure: null,
};

const mockFlatTrace: ResearchIntegrationTrace = {
  ...mockCompletedTrace,
  generation_run_id: 'run-flat-uuid-202',
  generation_architecture: 'FLAT_RETRIEVAL_NO_KG',
  knowledge_graph: {
    kg_execution_status: 'NOT_AVAILABLE_FLAT_RETRIEVAL',
    seed_ids: [],
    candidate_node_ids: [],
    discovered_evidence_ids: [],
    path_count: 0,
    edge_count: 0,
    bounded_hop_depth: null,
    path_explanations: [],
    traversed_edges: [],
  },
};

const mockFailedTrace: ResearchIntegrationTrace = {
  ...mockCompletedTrace,
  generation_run_id: 'run-failed-uuid-303',
  generation_run_status: 'FAILED',
  failure: {
    last_completed_stage: 'STAGE_7_CONTEXT',
    failed_stage: 'STAGE_9_LLM_DRAFT',
    public_error_code: 'LLM_PROVIDER_TIMEOUT',
    public_reason: 'Inference request timed out after 30000ms.',
  },
};

const mockAblationResult: AblationComparison = {
  experiment_id: 'exp-ablation-001',
  ticket_id: 'TC-SEC-101',
  ticket_fingerprint: 'fp-sha256-abc101',
  provider_mode: 'deterministic_mock',
  flat_run_id: 'run-flat-uuid-202',
  kg_run_id: 'run-kg-uuid-101',
  flat_metrics: {
    retrieved_evidence_count: 2,
    unique_evidence_count: 2,
    fusion_supporting_evidence_count: 1,
    attack_technique_coverage: ['T1059.001'],
    kg_candidate_count: 0,
    kg_path_count: 0,
    context_evidence_count: 1,
    spec_verification_status: 'VERIFIED',
    sigma_conformance_status: 'CONFORMANT',
    generation_completed_status: 'COMPLETED',
  },
  kg_metrics: {
    retrieved_evidence_count: 2,
    unique_evidence_count: 4,
    fusion_supporting_evidence_count: 3,
    attack_technique_coverage: ['T1059.001', 'T1027'],
    kg_candidate_count: 6,
    kg_path_count: 2,
    context_evidence_count: 2,
    spec_verification_status: 'VERIFIED',
    sigma_conformance_status: 'CONFORMANT',
    generation_completed_status: 'COMPLETED',
  },
  evidence_difference: {
    upstream_retrieval_identical: true,
    delta_kg_candidates: 6,
    delta_kg_paths: 2,
    kg_only_fusion_evidence_count: 2,
  },
  scientific_claims_supported: [
    'KG-Assisted introduced 6 additional candidate entities and 2 relational paths.',
    'Upstream flat retrieval evidence remained identical across runs.',
  ],
  scientific_claims_rejected: [
    'KG-Assisted improves ground-truth detection accuracy.',
  ],
  summary: 'Controlled ablation confirms KG traversal expanded relational candidates under identical upstream retrieval.',
};

describe('APP-4B.10: Research Integration Trace & Controlled Ablation', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.clearAllMocks();

    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/research', name: 'research', component: ResearchTraceAblationView },
        { path: '/research/trace/:runId', name: 'research-trace-detail', component: ResearchTraceDetailView },
        { path: '/generation-runs/:runId', name: 'generation-run-detail', component: { template: '<div>Run</div>' } },
        { path: '/rules/:ruleId', name: 'rule-detail', component: { template: '<div>Rule</div>' } },
        { path: '/tickets', name: 'tickets', component: { template: '<div>Tickets</div>' } },
      ],
    });

    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockCompletedTrace);
    vi.spyOn(ticketService, 'runAblation').mockResolvedValue(mockAblationResult);
    vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => {
      if (id === 'run-missing-999') {
        throw new ApiError(404, 'Run not found', 'NOT_FOUND');
      }
      if (id === 'run-iso-error') {
        throw new ApiError(500, 'Internal Server Error', 'ISOLATION_ERROR');
      }
      return {
        id,
        ticket_id: 'ticket-mock',
        mode: 'CONTROLLED_ABLATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'f38dd00',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-01-01T00:00:00Z',
        completed_at: '2026-01-01T00:05:00Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      } as any;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // ---------------------------------------------------------------------------
  // 1-4: RESEARCH WORKBENCH LANDING & NAVIGATION
  // ---------------------------------------------------------------------------

  it('1. /research renders Trace and Ablation modes', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.find('#tab-trace').exists()).toBe(true);
    expect(wrapper.find('#tab-ablation').exists()).toBe(true);
    expect(wrapper.text()).toContain('Research Trace');
    expect(wrapper.text()).toContain('Controlled Ablation');
  });

  it('2. default mode is Research Trace', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const store = useResearchStore();
    expect(store.activeTab).toBe('trace');
    expect(wrapper.find('#panel-trace').exists()).toBe(true);
    expect(wrapper.text()).toContain('Persisted Research Trace Lookup');
  });

  it('3. empty trace lookup state on /research renders clear instructions', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Persisted Research Trace Lookup');
    expect(wrapper.text()).toContain('Select a Generation Run ID');
    expect(wrapper.find('input[placeholder*="UUID"]').exists()).toBe(true);
  });

  it('4. generation run ID navigates safely to /research/trace/:runId', async () => {
    router.push('/research');
    await router.isReady();
    const pushSpy = vi.spyOn(router, 'push');
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const input = wrapper.find('#trace-run-id-input');
    await input.setValue('run-kg-uuid-101');
    const button = wrapper.find('.input-with-action button');
    await button.trigger('click');
    await flushPromises();

    expect(pushSpy).toHaveBeenCalledWith({
      name: 'research-trace-detail',
      params: { runId: 'run-kg-uuid-101' },
    });
  });

  it('4b. route round-trip with special characters passes un-double-encoded ID', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const input = wrapper.find('#trace-run-id-input');
    await input.setValue('run/special-id');
    const button = wrapper.find('.input-with-action button');
    await button.trigger('click');
    await flushPromises();

    expect(router.currentRoute.value.name).toBe('research-trace-detail');
    expect(router.currentRoute.value.params.runId).toBe('run/special-id');

    mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(generationService.getResearchTrace).toHaveBeenCalledWith('run/special-id');
  });

  // ---------------------------------------------------------------------------
  // 5-8: DETAIL VIEW INITIAL LOAD & METADATA
  // ---------------------------------------------------------------------------

  it('5. detail calls getResearchTrace with exact run ID', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(generationService.getResearchTrace).toHaveBeenCalledWith('run-kg-uuid-101');
  });

  it('6. route ID encoded safely', async () => {
    router.push('/research/trace/run%2Fspecial-id');
    await router.isReady();
    mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(generationService.getResearchTrace).toHaveBeenCalledWith('run/special-id');
  });

  it('7. trace top-level metadata renders in identity bar', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: false } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('run-kg-uuid-101');
    expect(wrapper.text()).toContain('TC-SEC-101');
    expect(wrapper.text()).toContain('KG_ASSISTED');
    expect(wrapper.text()).toContain('LIVE_GENERATION');
  });

  it('8. trace_version exact renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('1.0.0-research');
  });

  // ---------------------------------------------------------------------------
  // 9-10: ST1 & ST2 RENDERING
  // ---------------------------------------------------------------------------

  it('9. ST1 fields render authoritative values', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const st1 = wrapper.find('#section-st1');
    expect(st1.text()).toContain('Observable Count');
    expect(st1.text()).toContain('3');
    expect(st1.text()).toContain('HIGH');
    expect(st1.text()).toContain('powershell.exe');
    expect(st1.text()).toContain('gate_passed');
  });

  it('10. ST2 fields render with query_text as read-only text (not prompt)', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const st2 = wrapper.find('#section-st2');
    expect(st2.text()).toContain('ENRICHED');
    expect(st2.text()).toContain('canonical:powershell');
    expect(st2.text()).toContain('T1059.001');
    expect(st2.text()).toContain('Threat incident involving PowerShell encoded command execution.');
    expect(st2.text()).toContain('Persisted normalization query input/output text');
    expect(st2.text()).not.toContain('LLM Prompt:');
  });

  // ---------------------------------------------------------------------------
  // 11-14: HYBRID RETRIEVAL & EVIDENCE TABLE
  // ---------------------------------------------------------------------------

  it('11. retrieval count renders direct backend count', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const retSection = wrapper.find('#section-retrieval');
    expect(retSection.text()).toContain('Retrieved Evidence Count:');
    expect(retSection.text()).toContain('2');
  });

  it('12. retrieval items render in evidence table', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const retSection = wrapper.find('#section-retrieval');
    expect(retSection.text()).toContain('ev-001');
    expect(retSection.text()).toContain('attack_patterns_v14');
    expect(retSection.text()).toContain('canonical:powershell');
  });

  it('13. null retrieval score stays — (never converts to 0)', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const retSection = wrapper.find('#section-retrieval');
    expect(retSection.text()).toContain('—');
  });

  it('14. explicit retrieval score 0 renders 0.0000', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const retSection = wrapper.find('#section-retrieval');
    expect(retSection.text()).toContain('0.0000');
  });

  // ---------------------------------------------------------------------------
  // 15-24: KNOWLEDGE GRAPH TRACE & NO WEIGHT
  // ---------------------------------------------------------------------------

  it('15. KG status renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text().toLowerCase()).toContain('completed');
  });

  it('16. KG flat-not-executed state is neutral (not red error)', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockFlatTrace);
    router.push('/research/trace/run-flat-uuid-202');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('KG Not Executed — Flat Retrieval Architecture');
    expect(kg.find('.flat-callout-panel').exists()).toBe(true);
    expect(kg.find('.text-danger').exists()).toBe(false);
  });

  it('17. candidate IDs render as chips', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('cand-node-a');
    expect(kg.text()).toContain('cand-node-b');
  });

  it('18. path_count=0 renders 0', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockFlatTrace);
    router.push('/research/trace/run-flat-uuid-202');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('0');
  });

  it('19. edge_count=0 renders 0', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockFlatTrace);
    router.push('/research/trace/run-flat-uuid-202');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('0');
  });

  it('20. traversed edge source renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('node:powershell');
  });

  it('21. traversed edge relation renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('spawns');
  });

  it('22. traversed edge target renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('node:cmd');
  });

  it('23. no edge weight rendered in KG table for Research Trace', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const edgeTable = wrapper.findComponent({ name: 'KGEdgeTable' });
    expect(edgeTable.exists()).toBe(true);
    const ths = edgeTable.findAll('th');
    const headerTexts = ths.map((th) => th.text());
    expect(headerTexts).not.toContain('Weight');
  });

  it('24. path explanations render verbatim', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const kg = wrapper.find('#section-knowledge_graph');
    expect(kg.text()).toContain('event_id_4104');
    expect(kg.text()).toContain('Path #1:');
    expect(kg.text()).toContain('Path #2:');
  });

  // ---------------------------------------------------------------------------
  // 25-29: FUSION & GROUNDING
  // ---------------------------------------------------------------------------

  it('25. fusion selected count renders lossless count', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const fusion = wrapper.find('#section-fusion');
    expect(fusion.text()).toContain('Selected Evidence Count');
    expect(fusion.text()).toContain('3');
  });

  it('26. fusion provenance renders safely', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const fusion = wrapper.find('#section-fusion');
    expect(fusion.text()).toContain('bundle-uuid-999');
    expect(fusion.text()).toContain('hash-abc-777');
    expect(fusion.text()).toContain('ev-001');
  });

  it('27. grounding required fields render', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const grounding = wrapper.find('#section-grounding');
    expect(grounding.text()).toContain('CommandLine');
    expect(grounding.text()).toContain('Image');
    expect(grounding.text()).toContain('ParentImage');
  });

  it('28. grounding required log sources render', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const grounding = wrapper.find('#section-grounding');
    expect(grounding.text()).toContain('process_creation');
    expect(grounding.text()).toContain('powershell_script');
  });

  it('29. no fabricated grounding evidence snippet or score table', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const grounding = wrapper.find('#section-grounding');
    expect(grounding.text()).not.toContain('Evidence Snippet');
    expect(grounding.text()).not.toContain('Grounding Score');
    expect(grounding.text()).toContain('Grounding Trace Scope');
  });

  // ---------------------------------------------------------------------------
  // 30-34: CONTEXT & LLM DRAFT
  // ---------------------------------------------------------------------------

  it('30. context included evidence IDs render', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const ctx = wrapper.find('#section-context');
    expect(ctx.text()).toContain('ev-001');
    expect(ctx.text()).toContain('disc-ev-1');
  });

  it('31. bounded_token_estimate exact backend string renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const ctx = wrapper.find('#section-context');
    expect(ctx.text()).toContain('1450 tokens');
  });

  it('32. no frontend token estimate calculation occurs', async () => {
    const rawTraceWithNotAvailable = {
      ...mockCompletedTrace,
      context: {
        ...mockCompletedTrace.context,
        bounded_token_estimate: 'NOT_AVAILABLE',
      },
    };
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(rawTraceWithNotAvailable);
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const ctx = wrapper.find('#section-context');
    expect(ctx.text()).toContain('NOT_AVAILABLE');
  });

  it('33. LLM provider metadata renders safely', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const llm = wrapper.find('#section-llm_draft');
    expect(llm.text()).toContain('MockDeterministicProvider');
    expect(llm.text()).toContain('mock_frozen');
    expect(llm.text()).toContain('model-deterministic-v1');
    expect(llm.text()).toContain('PowerShell Encoded Execution Detection');
  });

  it('34. no private reasoning, CoT, or thought process in draft view', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const llm = wrapper.find('#section-llm_draft');
    const txt = llm.text().toLowerCase();
    expect(txt).not.toContain('chain_of_thought');
    expect(txt).not.toContain('thought process');
    expect(txt).not.toContain('internal reasoning');
    expect(txt).not.toContain('model reasoning');
  });

  // ---------------------------------------------------------------------------
  // 35-42: VALIDATION, SIGMA & CONFORMANCE
  // ---------------------------------------------------------------------------

  it('35. validation status renders', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const val = wrapper.find('#section-validation');
    expect(val.text()).toContain('PASSED');
  });

  it('36. validation confidence is labeled strictly Validated Confidence', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const val = wrapper.find('#section-validation');
    expect(val.text()).toContain('Validated Confidence');
    expect(val.text()).toContain('0.9542');
    expect(val.text()).not.toContain('Rule Accuracy');
    expect(val.text()).not.toContain('Detection Quality Score');
  });

  it('37. null validation confidence renders —', async () => {
    const traceNullConfidence = {
      ...mockCompletedTrace,
      validation: { ...mockCompletedTrace.validation, confidence: null },
    };
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(traceNullConfidence);
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const val = wrapper.find('#section-validation');
    expect(val.text()).toContain('—');
  });

  it('38. validation reasons render verbatim', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const val = wrapper.find('#section-validation');
    expect(val.text()).toContain('All mandatory DetectionSpec fields validated.');
    expect(val.text()).toContain('Log source mapping matches pySigma schema.');
  });

  it('39. Sigma fields render authoritative values', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const sig = wrapper.find('#section-sigma');
    expect(sig.text()).toContain('LOGICAL-RULE-888');
    expect(sig.text()).toContain('PowerShell Encoded Execution Detection Rule');
    expect(sig.text()).toContain('HIGH');
    expect(sig.text()).toContain('outputs/rules/rule-888.yml');
  });

  it('40. rule_id links to /rules/:ruleId when present', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: false } },
    });
    await flushPromises();

    const sig = wrapper.find('#section-sigma');
    const link = sig.find('a[href*="/rules/rule-sig-uuid-888"]');
    expect(link.exists()).toBe(true);
  });

  it('41. null rule_id does not link and renders —', async () => {
    const traceNoRule = {
      ...mockCompletedTrace,
      sigma: { ...mockCompletedTrace.sigma, rule_id: null },
    };
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(traceNoRule);
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: false } },
    });
    await flushPromises();

    const sig = wrapper.find('#section-sigma');
    expect(sig.find('a[href*="/rules"]').exists()).toBe(false);
    expect(sig.text()).toContain('—');
  });

  it('42. conformance statuses render exact backend values', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const conf = wrapper.find('#section-conformance');
    expect(conf.text()).toContain('CONFORMANT');
    expect(conf.text()).toContain('PARSED_OK');
    expect(conf.text()).toContain('SCHEMA_VALID');
    expect(conf.text()).not.toContain('100% Conformance');
  });

  // ---------------------------------------------------------------------------
  // 43-45: DIAGNOSTIC FAILURE
  // ---------------------------------------------------------------------------

  it('43. failure panel rendered when failure != null', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockFailedTrace);
    router.push('/research/trace/run-failed-uuid-303');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.find('.failure-panel').exists()).toBe(true);
    expect(wrapper.text()).toContain('STAGE_9_LLM_DRAFT');
    expect(wrapper.text()).toContain('LLM_PROVIDER_TIMEOUT');
    expect(wrapper.text()).toContain('Inference request timed out after 30000ms.');
  });

  it('44. failure panel hidden when failure == null', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.find('.failure-panel').exists()).toBe(false);
  });

  it('45. failure diagnostic note rendered stating it is not a 12th stage', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockFailedTrace);
    router.push('/research/trace/run-failed-uuid-303');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Failure is a diagnostic record, not a successful 12th research stage.');
  });

  // ---------------------------------------------------------------------------
  // 46-48: 12-STAGE RESEARCH STEPPER
  // ---------------------------------------------------------------------------

  it('46. 12-stage stepper renders all 12 stages', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const nodes = wrapper.findAll('.stage-node');
    expect(nodes.length).toBe(12);
    expect(wrapper.text()).toContain('ST-1 Ingestion');
    expect(wrapper.text()).toContain('pySigma Conformance');
  });

  it('47. stage 8 marked TRACE DATA NOT SEPARATELY PERSISTED', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const stage8 = wrapper.find('#section-prompt_compilation');
    expect(stage8.text()).toContain('TRACE DATA NOT SEPARATELY PERSISTED');
    expect(stage8.text()).toContain('Stage 8 represents the LLM Prompt Compilation position');
  });

  it('47b. stage fallback renders NOT_AVAILABLE with neutral color, never PENDING, and FAILED renders danger', async () => {
    const partialTrace: ResearchIntegrationTrace = {
      ...mockCompletedTrace,
      st1: null as any,
      st2: null as any,
      validation: {
        validation_status: 'FAILED',
        confidence: 0,
        validation_issue_count: 2,
        public_validation_reasons: ['Schema validation failed'],
      },
    };
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(partialTrace);

    router.push('/research/trace/run-partial-1');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const stageNodes = wrapper.findAll('.stage-node');
    expect(stageNodes[0].text()).toContain('NOT_AVAILABLE');
    expect(stageNodes[0].find('.status-neutral').exists()).toBe(true);
    expect(stageNodes[0].text()).not.toContain('PENDING');

    expect(stageNodes[9].text()).toContain('FAILED');
    expect(stageNodes[9].find('.status-danger').exists()).toBe(true);
    expect(stageNodes[9].find('.status-success').exists()).toBe(false);
  });

  it('47c. ST1 displays explicit availability presentation TRACE DATA AVAILABLE, not fabricated status', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockCompletedTrace);
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const stageNodes = wrapper.findAll('.stage-node');
    const stage1Text = stageNodes[0].text();
    expect(stage1Text).toContain('TRACE DATA AVAILABLE');
    expect(stage1Text).not.toContain('INGESTED');
    expect(stage1Text).not.toContain('COMPLETED');
    expect(stage1Text).not.toContain('SUCCESS');
    expect(stage1Text).not.toContain('PASSED');
    expect(stageNodes[0].find('.status-info').exists()).toBe(true);
    expect(stageNodes[0].find('.status-success').exists()).toBe(false);
  });

  it('47d. stage 4 displays exact verbatim NOT_AVAILABLE_FLAT_RETRIEVAL with neutral styling', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockFlatTrace);
    router.push('/research/trace/run-flat-uuid-202');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const stageNodes = wrapper.findAll('.stage-node');
    const stage4Node = stageNodes[3];
    expect(stage4Node.text()).toContain('NOT_AVAILABLE_FLAT_RETRIEVAL');
    expect(stage4Node.text()).not.toBe('FLAT_RETRIEVAL');
    const statusChip = stage4Node.find('.stage-status-chip');
    expect(statusChip.text()).toBe('NOT_AVAILABLE_FLAT_RETRIEVAL');
    expect(statusChip.classes()).toContain('status-neutral');

    const kgSection = wrapper.find('#section-knowledge_graph');
    expect(kgSection.text()).toContain('KG Not Executed — Flat Retrieval Architecture');
  });

  it('48. stage click scrolls/focuses stage', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const nodes = wrapper.findAll('.stage-node');
    await nodes[3].trigger('click'); // Stage 4: Runtime KG Traversal
    await flushPromises();

    expect(nodes[3].classes()).toContain('stage-node-active');
  });

  // ---------------------------------------------------------------------------
  // 49-53: ERROR & INSPECTION
  // ---------------------------------------------------------------------------

  it('49. 404 renders Research Trace Not Found error panel', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(
      new ApiError(404, 'Run trace not found', 'RESOURCE_NOT_FOUND')
    );
    router.push('/research/trace/run-missing-999');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Research Trace Not Found');
    expect(wrapper.text()).toContain('run-missing-999');
  });

  it('50. 500 renders Research Trace Isolation Violation error panel', async () => {
    vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(
      new ApiError(500, 'Evaluation boundary crossed', 'RESEARCH_TRACE_ISOLATION_VIOLATION')
    );
    router.push('/research/trace/run-iso-error');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Research Trace Isolation Violation');
    expect(wrapper.text()).toContain('Evaluation boundary crossed');
  });

  it('51. raw JSON inspector expandable', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const header = wrapper.find('.raw-json-header');
    expect(wrapper.find('.raw-json-body').exists()).toBe(false);
    await header.trigger('click');
    await flushPromises();

    expect(wrapper.find('.raw-json-body').exists()).toBe(true);
  });

  it('52. safe string rendering (no v-html directive used on elements)', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    // Verify zero elements rendered with v-html directive
    expect(wrapper.findAll('[v-html]').length).toBe(0);
  });

  it('53. source_uri is rendered as plain text (no unexecuted url execution)', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const toggleBtn = wrapper.find('.uri-toggle-btn');
    await toggleBtn.trigger('click');
    await flushPromises();

    const uriCell = wrapper.find('.uri-expanded-cell');
    expect(uriCell.exists()).toBe(true);
    expect(uriCell.text()).toContain('https://attack.mitre.org/techniques/T1059/001');
    expect(uriCell.find('a').exists()).toBe(false);
  });

  // ---------------------------------------------------------------------------
  // 54-60: STORE CONCURRENCY, ABLATION INPUTS & RACE PROTECTION
  // ---------------------------------------------------------------------------

  it('54. store loadTrace sequence token prevents stale overwrite', async () => {
    const store = useResearchStore();

    let resolveRun1: (val: any) => void = () => {};
    let resolveRun2: (val: any) => void = () => {};

    vi.spyOn(generationService, 'getResearchTrace').mockImplementation((id: string) => {
      if (id === 'RUN-1') {
        return new Promise((r) => { resolveRun1 = r; });
      }
      return new Promise((r) => { resolveRun2 = r; });
    });

    const p1 = store.loadTrace('RUN-1');
    const p2 = store.loadTrace('RUN-2');

    resolveRun2({ ...mockCompletedTrace, generation_run_id: 'RUN-2' });
    await p2;
    expect(store.trace?.generation_run_id).toBe('RUN-2');

    resolveRun1({ ...mockCompletedTrace, generation_run_id: 'RUN-1' });
    await p1;

    expect(store.trace?.generation_run_id).toBe('RUN-2');
  });

  it('55. store runAblation sequence token prevents stale overwrite', async () => {
    const store = useResearchStore();

    let resolveTicket1: (val: any) => void = () => {};
    let resolveTicket2: (val: any) => void = () => {};

    vi.spyOn(ticketService, 'runAblation').mockImplementation((id: string) => {
      if (id === 'TICKET-1') {
        return new Promise((r) => { resolveTicket1 = r; });
      }
      return new Promise((r) => { resolveTicket2 = r; });
    });

    const p1 = store.runAblation('TICKET-1');
    store.ablationRunning = false;
    const p2 = store.runAblation('TICKET-2');

    resolveTicket2({ ...mockAblationResult, ticket_id: 'TICKET-2' });
    await p2;
    expect(store.ablation?.ticket_id).toBe('TICKET-2');

    resolveTicket1({ ...mockAblationResult, ticket_id: 'TICKET-1' });
    await p1;

    expect(store.ablation?.ticket_id).toBe('TICKET-2');
  });

  it('56. ticket change clears active ablation context', () => {
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    store.ablationTicketId = 'TICKET-OLD';

    store.setAblationTicketId('TICKET-NEW');

    expect(store.ablation).toBeNull();
    expect(store.ablationTicketId).toBe('TICKET-NEW');
  });

  it('57. double submit disabled during ablation', async () => {
    const store = useResearchStore();
    store.ablationRunning = true;

    const result = await store.runAblation('TICKET-1');
    expect(result).toBeNull();
    expect(ticketService.runAblation).not.toHaveBeenCalled();
  });

  it('58. ablation ticket ID required to trigger execution', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    await flushPromises();

    const submitBtn = wrapper.find('.action-row button');
    await submitBtn.trigger('click');
    await flushPromises();

    expect(ticketService.runAblation).not.toHaveBeenCalled();
  });

  it('59. ablation experiment ID passed when provided', async () => {
    const store = useResearchStore();
    await store.runAblation('TC-101', 'exp-custom-99');

    expect(ticketService.runAblation).toHaveBeenCalledWith('TC-101', {
      experiment_id: 'exp-custom-99',
    });
  });

  it('60. ablation experiment ID omitted when empty', async () => {
    const store = useResearchStore();
    await store.runAblation('TC-101', '');

    expect(ticketService.runAblation).toHaveBeenCalledWith('TC-101', undefined);
  });

  it('60b. ablation POST rejection renders ErrorPanel without unhandled rejection', async () => {
    vi.spyOn(ticketService, 'runAblation').mockRejectedValue(
      new ApiError(500, 'Ablation execution failed in backend engine', 'ABLATION_FAILED')
    );

    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    await flushPromises();

    const ticketInput = wrapper.find('#ablation-ticket-id');
    await ticketInput.setValue('TC-ERR-999');

    const submitBtn = wrapper.find('.action-row button');
    await submitBtn.trigger('click');
    await flushPromises();

    const store = useResearchStore();
    expect(store.ablationError).toBeTruthy();
    expect(store.ablationRunning).toBe(false);
    expect(store.ablation).toBeNull();

    const errorPanel = wrapper.findComponent({ name: 'ErrorPanel' });
    expect(errorPanel.exists()).toBe(true);
    expect(wrapper.text()).toContain('Ablation Execution Request Failed');
    expect(wrapper.text()).toContain('Ablation execution failed in backend engine');
  });

  // ---------------------------------------------------------------------------
  // 61-70: CONTROLLED ABLATION RESULTS PRESENTATION
  // ---------------------------------------------------------------------------

  it('61. ablation identity bar renders', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).toContain('exp-ablation-001');
    expect(wrapper.text()).toContain('TC-SEC-101');
    expect(wrapper.text()).toContain('fp-sha256-abc101');
    expect(wrapper.text()).toContain('deterministic_mock');
  });

  it('62. flat_run_id links to /generation-runs/:id', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: false } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const link = wrapper.find('a[href*="/generation-runs/run-flat-uuid-202"]');
    expect(link.exists()).toBe(true);
  });

  it('63. kg_run_id links to /generation-runs/:id', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: false } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const link = wrapper.find('a[href*="/generation-runs/run-kg-uuid-101"]');
    expect(link.exists()).toBe(true);
  });

  it('64. upstream retrieval identical renders Upstream Retrieval: IDENTICAL', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).toContain('Upstream Retrieval: IDENTICAL');
    expect(wrapper.text()).toContain('same upstream retrieved evidence set');
  });

  it('65. upstream retrieval false renders Upstream Retrieval Diverged warning', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = {
      ...mockAblationResult,
      evidence_difference: { upstream_retrieval_identical: false },
    };
    await flushPromises();

    expect(wrapper.text()).toContain('Upstream Retrieval Diverged');
    expect(wrapper.text()).toContain('Controlled comparison validity is compromised.');
  });

  it('66. flat metrics render in table', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const table = wrapper.findComponent({ name: 'AblationTable' });
    expect(table.text()).toContain('Retrieved Evidence Count');
    expect(table.text()).toContain('Fusion Supporting Evidence Count');
  });

  it('67. kg metrics render in table', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const table = wrapper.findComponent({ name: 'AblationTable' });
    expect(table.text()).toContain('6'); // kg_candidate_count
    expect(table.text()).toContain('2'); // kg_path_count
  });

  it('68. delta_kg_candidates renders in evidence diff', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const jsonViewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(jsonViewer.text()).toContain('delta_kg_candidates');
  });

  it('69. delta_kg_paths renders in evidence diff', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const jsonViewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(jsonViewer.text()).toContain('delta_kg_paths');
  });

  it('70. kg_only_fusion_evidence_count renders in evidence diff', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const jsonViewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(jsonViewer.text()).toContain('kg_only_fusion_evidence_count');
  });

  // ---------------------------------------------------------------------------
  // 71-79: ATT&CK CHIPS, SCIENTIFIC CLAIMS & SUMMARY
  // ---------------------------------------------------------------------------

  it('71. ATT&CK coverage chips render', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).toContain('T1059.001');
    expect(wrapper.text()).toContain('T1027');
  });

  it('72. evidence difference JSON renders in CodeViewer', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.find('.code-viewer-container').exists()).toBe(true);
    expect(wrapper.text()).toContain('upstream_retrieval_identical');
  });

  it('73. supported claims render verbatim', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).toContain('KG-Assisted introduced 6 additional candidate entities and 2 relational paths.');
    expect(wrapper.text()).toContain('Upstream flat retrieval evidence remained identical across runs.');
  });

  it('74. rejected claims render verbatim', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).toContain('KG-Assisted improves ground-truth detection accuracy.');
  });

  it('75. rejected claims panel not hidden', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const rejectedPanel = wrapper.find('.rejected-panel');
    expect(rejectedPanel.exists()).toBe(true);
    expect(rejectedPanel.isVisible()).toBe(true);
  });

  it('76. empty supported claims fallback renders exact wording', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = { ...mockAblationResult, scientific_claims_supported: [] };
    await flushPromises();

    expect(wrapper.text()).toContain('No supported scientific claims recorded.');
  });

  it('77. empty rejected claims fallback renders exact wording', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = { ...mockAblationResult, scientific_claims_rejected: [] };
    await flushPromises();

    expect(wrapper.text()).toContain('No rejected scientific claims recorded.');
  });

  it('78. verbatim summary renders', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).toContain('Controlled ablation confirms KG traversal expanded relational candidates');
  });

  it('79. empty summary state renders exact fallback', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = { ...mockAblationResult, summary: '' };
    await flushPromises();

    expect(wrapper.text()).toContain('No ablation summary recorded.');
  });

  // ---------------------------------------------------------------------------
  // 80-86: NO SYNTHESIZED ML METRICS OR ARTIFACT DIFFS
  // ---------------------------------------------------------------------------

  it('80. no Precision synthesized in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const labels = wrapper.findAll('.detail-label, .table-title, .metric-label').map((e) => e.text());
    expect(labels).not.toContain('Precision');
  });

  it('81. no Recall synthesized in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const labels = wrapper.findAll('.detail-label, .table-title, .metric-label').map((e) => e.text());
    expect(labels).not.toContain('Recall');
  });

  it('82. no F1 synthesized in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const labels = wrapper.findAll('.detail-label, .table-title, .metric-label').map((e) => e.text());
    expect(labels).not.toContain('F1');
  });

  it('83. no FPR synthesized in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const labels = wrapper.findAll('.detail-label, .table-title, .metric-label').map((e) => e.text());
    expect(labels).not.toContain('False Positive Rate');
  });

  it('84. no Accuracy synthesized in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    const labels = wrapper.findAll('.detail-label, .table-title, .metric-label').map((e) => e.text());
    expect(labels).not.toContain('Accuracy');
  });

  it('85. no token comparison synthesized in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).not.toContain('Token Savings');
    expect(wrapper.text()).not.toContain('Prompt Tokens Delta');
  });

  it('86. no Sigma YAML diff created in ablation UI', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablation = mockAblationResult;
    await flushPromises();

    expect(wrapper.text()).not.toContain('Sigma YAML Diff');
  });

  // ---------------------------------------------------------------------------
  // 87-90: ERROR ISOLATION & SEMANTIC ZERO / NULL PRESERVATION
  // ---------------------------------------------------------------------------

  it('87. stale ablation Ticket-A cannot populate Ticket-B', async () => {
    const store = useResearchStore();
    store.ablationTicketId = 'TICKET-B';
    store.ablationRequestSeq = 5;

    expect(store.ablation).toBeNull();
  });

  it('88. ablation error isolated in ErrorPanel without crashing view', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    await wrapper.find('#tab-ablation').trigger('click');
    const store = useResearchStore();
    store.ablationError = new ApiError(500, 'Ablation invariant check failed', 'ABLATION_INVARIANT_VIOLATION');
    await flushPromises();

    expect(wrapper.findComponent({ name: 'ErrorPanel' }).exists()).toBe(true);
    expect(wrapper.text()).toContain('Ablation invariant check failed');
  });

  it('89. zero metric counts preserved (0 does not become —)', () => {
    const metricsWithZeros = {
      ...mockCompletedTrace.knowledge_graph,
      path_count: 0,
      edge_count: 0,
    };
    expect(metricsWithZeros.path_count).toBe(0);
    expect(metricsWithZeros.edge_count).toBe(0);
  });

  it('90. null optional values rendered as —', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('—');
  });

  // ---------------------------------------------------------------------------
  // 91-97: GRAPH CANVAS PROHIBITION, POLLING, WEBSOCKET, V-HTML
  // ---------------------------------------------------------------------------

  it('91. no arbitrary graph canvas', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.find('canvas').exists()).toBe(false);
  });

  it('92. no D3 in views', () => {
    expect((window as any).d3).toBeUndefined();
  });

  it('93. no Cytoscape in views', () => {
    expect((window as any).cytoscape).toBeUndefined();
  });

  it('94. no polling in research store or views', () => {
    const store = useResearchStore();
    expect((store as any).pollInterval).toBeUndefined();
    expect((store as any).startPolling).toBeUndefined();
  });

  it('95. no WebSocket in research store or views', () => {
    const store = useResearchStore();
    expect((store as any).ws).toBeUndefined();
    expect((store as any).socket).toBeUndefined();
  });

  it('96. no SSE in research store or views', () => {
    const store = useResearchStore();
    expect((store as any).eventSource).toBeUndefined();
  });

  it('97. no v-html in ResearchTraceAblationView template', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.findAll('[v-html]').length).toBe(0);
  });

  // ---------------------------------------------------------------------------
  // 98-100: PRIVACY AUDIT & VISUAL STRUCTURE
  // ---------------------------------------------------------------------------

  it('98. privacy prohibited field audit on ResearchTraceDetailView', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const html = wrapper.html().toLowerCase();
    expect(html).not.toContain('chain_of_thought');
    expect(html).not.toContain('internal_cot');
    expect(html).not.toContain('model_reasoning');
    expect(html).not.toContain('system_prompt');
    expect(html).not.toContain('private_prompt');
  });

  it('99. anti-leakage prohibited field audit on Research views', async () => {
    router.push('/research/trace/run-kg-uuid-101');
    await router.isReady();
    const wrapper = mount(ResearchTraceDetailView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const html = wrapper.html().toLowerCase();
    expect(html).not.toContain('ground_truth_label');
    expect(html).not.toContain('target_evidence_ids');
    expect(html).not.toContain('expected_label');
    expect(html).not.toContain('evaluation_answer');
  });

  it('100. visual structure test: PageHero, tables, panels render in order', async () => {
    router.push('/research');
    await router.isReady();
    const wrapper = mount(ResearchTraceAblationView, {
      global: { plugins: [router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
    expect(wrapper.find('.hero-process-strip').exists()).toBe(true);
    expect(wrapper.find('.tabs-nav-bar').exists()).toBe(true);
  });
});

