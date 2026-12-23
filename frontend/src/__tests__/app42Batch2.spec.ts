import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createRouter, createWebHistory } from 'vue-router';
import { createPinia, setActivePinia } from 'pinia';
import ResearchTraceDetailView from '@/views/ResearchTraceDetailView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import { generationService } from '@/services/generationService';
import { useResearchStore } from '@/stores/research';
import { useGenerationRunsStore } from '@/stores/generationRuns';
import type { GenerationRunResponse } from '@/types/generation';
import type { ResearchIntegrationTrace } from '@/types/research';

// Mock verifyCanonicalStages directly from rehearsal script logic
const { verifyCanonicalStages } = require('../../../scripts/rehearse_app4_demo.cjs');

// Mock routes
const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/research/trace/:runId', component: ResearchTraceDetailView },
    { path: '/generation-runs/:runId', component: GenerationRunDetailView },
    { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
    { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
    { path: '/tickets', component: { template: '<div>Tickets</div>' } },
    { path: '/research', component: { template: '<div>Research</div>' } },
  ],
});

const mockTrace: ResearchIntegrationTrace = {
  trace_version: '1.0.0',
  generation_run_id: 'run-test-uuid-42',
  ticket_id: 'TICKET-LLM-001',
  mode: 'LIVE_GENERATION',
  generation_architecture: 'TWO_HOP_KG_FUSION',
  generation_run_status: 'COMPLETED',
  created_at: '2026-11-15T08:00:00Z',
  st1: {
    quality_gate_result: { gate_passed: true },
    observable_count: 2,
    observable_types: ['command_line', 'process_image'],
    normalized_observable_summaries: [],
    severity: 'high',
  },
  st2: {
    canonical_entity_ids: ['ENT-001'],
    attack_technique_ids: ['T1059.001'],
    query_text: 'powershell execution',
    grounded_reference_count: 1,
    enrichment_status: 'SUCCESS',
  },
  retrieval: {
    retrieval_status: 'SUCCESS',
    retrieved_count: 15,
    top_evidence_ids: ['EV-001', 'EV-002'],
    evidence_items: [
      {
        evidence_id: 'EV-001',
        source_dataset: 'atomic_red_team',
        source_uri: 'atomic/T1059.001.md',
        retrieval_score: 0.9521,
        canonical_entity_id: 'ENT-001',
        rank: 1,
        exact_match: true,
        bm25_score: 12.4,
        dense_score: 0.88,
        rrf_score: 0.033,
      },
    ],
  },
  knowledge_graph: {
    kg_execution_status: 'SUCCESS',
    seed_ids: ['ENT-001'],
    candidate_node_ids: ['ENT-001', 'ENT-002', 'ENT-003'],
    discovered_evidence_ids: ['EV-001'],
    path_count: 2,
    edge_count: 3,
    bounded_hop_depth: 2,
    path_explanations: ['ENT-001 executes powershell -> ENT-002 spawns child process'],
    traversed_edges: [
      { source_node: 'powershell.exe', relation: 'spawns', target_node: 'conhost.exe' },
    ],
  },
  fusion: {
    fusion_status: 'SUCCESS',
    bundle_id: 'BUNDLE-001',
    bundle_hash: 'abc123sha256',
    conflict_information: null,
    supporting_evidence_ids: ['EV-001'],
    secondary_evidence_ids: [],
    candidate_count: 5,
    selected_evidence_count: 1,
    provenance_summaries: [{ source: 'atomic_red_team', count: 1 }],
  },
  grounding: {
    grounding_status: 'SUCCESS',
    required_fields: ['Image', 'CommandLine'],
    required_log_sources: ['process_creation'],
  },
  context: {
    context_status: 'SUCCESS',
    included_evidence_ids: ['EV-001'],
    included_attack_techniques: ['T1059.001'],
    required_fields: ['Image', 'CommandLine'],
    required_log_sources: ['process_creation'],
    evidence_item_count: 1,
    bounded_token_estimate: '450 tokens',
  },
  llm_draft: {
    draft_status: 'SUCCESS',
    provider_class: 'ControlledDemoLLMProvider',
    provider_mode: 'CONTROLLED_TEST_PROVIDER',
    model_identifier: 'deterministic-offline-model',
    draft_generated: true,
    draft_title: 'Grounded Detection Rule for powershell.exe',
    draft_evidence_ids: ['EV-001'],
    draft_attack_technique_ids: ['T1059.001'],
    draft: {
      title: 'Grounded Detection Rule for powershell.exe',
      detection_objective: 'Detects behavioral execution of powershell.exe matching grounded evidence.',
      log_source: { category: 'process_creation', product: 'windows' },
      attack_techniques: [{ attack_id: 'T1059.001', technique_name: 'PowerShell' }],
      selection_conditions: [
        { selection_id: 'sel_img', field: 'Image', operator: 'endswith', value: 'powershell.exe', evidence_ids: ['EV-001'] },
        { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['EV-001'] },
      ],
      filters: [],
      condition: 'sel_img and sel_cmd',
      evidence_ids: ['EV-001'],
    },
  },
  validation: {
    validation_status: 'VERIFIED',
    confidence: 1.0,
    validation_issue_count: 0,
    public_validation_reasons: ['All schema invariants verified'],
    verified_spec_id: 'spec-test-uuid-42',
  },
  sigma: {
    rule_id: 'rule-test-uuid-42',
    logical_rule_id: 'LR-DEMO-RUN-001',
    version: 1,
    status: 'ACTIVE',
    sigma_title: 'Grounded Detection Rule for powershell.exe',
    sigma_level: 'high',
    sigma_logsource: { category: 'process_creation', product: 'windows' },
    rule_artifact_path: 'rules/powershell.yml',
  },
  conformance: {
    external_validation_status: 'CONFORMANCE_VERIFIED',
    parser_status: 'PASS',
    schema_status: 'VALID',
    error_count: 0,
    warning_count: 0,
  },
  failure: null,
};

const mockRun: GenerationRunResponse = {
  id: 'run-test-uuid-42',
  ticket_id: 'TICKET-LLM-001',
  mode: 'LIVE_GENERATION',
  status: 'COMPLETED',
  current_stage: 'RULE_READY',
  research_checkpoint: 'f38dd00',
  authoritative_case_id: null,
  generation_architecture: 'TWO_HOP_KG_FUSION',
  error_code: null,
  safe_error_message: null,
  started_at: '2026-11-15T08:00:00Z',
  completed_at: '2026-11-15T08:00:05Z',
  steps: [
    {
      id: 'step-8',
      generation_run_id: 'run-test-uuid-42',
      stage_name: 'DRAFT_GENERATED',
      step_order: 8,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 250,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        draft: mockTrace.llm_draft.draft,
        provider_class: 'ControlledDemoLLMProvider',
      },
      created_at: '2026-11-15T08:00:03Z',
    },
    {
      id: 'step-9',
      generation_run_id: 'run-test-uuid-42',
      stage_name: 'SPEC_VERIFIED',
      step_order: 9,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 120,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        verified_spec_id: 'spec-test-uuid-42',
      },
      created_at: '2026-11-15T08:00:04Z',
    },
    {
      id: 'step-10',
      generation_run_id: 'run-test-uuid-42',
      stage_name: 'RULE_COMPILED',
      step_order: 10,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 80,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        rule_id: 'rule-test-uuid-42',
      },
      created_at: '2026-11-15T08:00:04Z',
    },
    {
      id: 'step-11',
      generation_run_id: 'run-test-uuid-42',
      stage_name: 'RULE_VALIDATED',
      step_order: 11,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 50,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        pysigma_ast_status: 'PASS',
        schema_status: 'VALID',
      },
      created_at: '2026-11-15T08:00:04Z',
    },
    {
      id: 'step-12',
      generation_run_id: 'run-test-uuid-42',
      stage_name: 'RULE_READY',
      step_order: 12,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 30,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        rule_id: 'rule-test-uuid-42',
      },
      created_at: '2026-11-15T08:00:05Z',
    },
  ],
  evidence_snapshot: null,
  detection_specification: {
    id: 'spec-test-uuid-42',
    generation_run_id: 'run-test-uuid-42',
    title: 'Grounded Detection Rule for powershell.exe',
    validation_status: 'VERIFIED',
    validated_confidence: 1.0,
    attack_techniques: [{ attack_id: 'T1059.001', technique_name: 'PowerShell' }],
    log_source: { category: 'process_creation', product: 'windows' },
    selection_conditions: [
      { selection_id: 'sel_img', field: 'Image', operator: 'endswith', value: 'powershell.exe', evidence_ids: ['EV-001'] },
      { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['EV-001'] },
    ],
    filters: [],
    condition: 'sel_img and sel_cmd',
    spec_hash: 'sha256-spec-hash-1234567890',
    generated_at: '2026-11-15T08:00:04Z',
  },
  rule_id: 'rule-test-uuid-42',
  logical_rule_id: 'LR-DEMO-RUN-001',
  rule_yaml: 'id: rule-test-uuid-42\ntitle: Grounded Detection Rule for powershell.exe\n',
};

describe('APP-4.2 Batch 2: Research Trace Analysis & Draft-to-Spec Comparison', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.clearAllMocks();
  });

  async function mountTraceView(traceData = mockTrace, runData = mockRun) {
    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(traceData);
    vi.spyOn(generationService, 'get').mockResolvedValue(runData);

    const store = useResearchStore();
    store.trace = traceData;

    await router.push(`/research/trace/${traceData.generation_run_id}`);
    await router.isReady();

    const wrapper = mount(ResearchTraceDetailView, {
      global: {
        plugins: [router],
        stubs: {
          PageHero: { template: '<div class="page-hero"><slot name="metadata"/><slot name="actions"/></div>' },
          PanelCard: {
            props: ['title'],
            template: '<div class="panel-card"><h4>{{ title }}</h4><slot /></div>',
          },
          MetricCard: { template: '<div class="metric-card"><slot /></div>' },
          StatusBadge: { template: '<span class="status-badge">{{ $attrs.status }}</span>' },
          CodeViewer: { template: '<pre class="code-viewer">{{ $attrs.content }}</pre>' },
          PrimaryButton: { template: '<button class="primary-btn"><slot /></button>' },
          SecondaryButton: { template: '<button class="secondary-btn"><slot /></button>' },
          LoadingSkeleton: { template: '<div class="skeleton" />' },
          ErrorPanel: { template: '<div class="error-panel">{{ $attrs.error }}</div>' },
          EmptyState: { template: '<div class="empty-state">{{ $attrs.title }}</div>' },
          KGEdgeTable: { template: '<table class="kg-table" />' },
        },
      },
    });
    await flushPromises();
    return wrapper;
  }

  it('1. Draft-to-spec comparison with matching conditions shows RETAINED status', async () => {
    const wrapper = await mountTraceView();
    expect(wrapper.text()).toContain('Comparative Analysis: LLM Proposed Draft vs. Verified Detection Specification');
    expect(wrapper.text()).toContain('RETAINED');
    expect(wrapper.text()).toContain('All selection IDs, field names, operators, values, and evidence references retained');
    expect(wrapper.text()).toContain('Boolean condition expression retained without modification');
  });

  it('2. Draft-to-spec comparison with differing conditions shows RECORDED_DIFFERENCE', async () => {
    const diffRun = JSON.parse(JSON.stringify(mockRun));
    diffRun.detection_specification.selection_conditions = [
      { selection_id: 'sel_img', field: 'Image', operator: 'endswith', value: 'pwsh.exe', evidence_ids: ['EV-001'] },
      { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-encodedcommand', evidence_ids: ['EV-001'] },
    ];
    diffRun.detection_specification.condition = 'sel_img and not sel_cmd';

    const wrapper = await mountTraceView(mockTrace, diffRun);
    expect(wrapper.text()).toContain('RECORDED_DIFFERENCE');
    expect(wrapper.text()).toContain('Recorded difference in selection conditions');
  });

  it('3. Missing draft renders NOT_VERIFIED status', async () => {
    const noDraftTrace = JSON.parse(JSON.stringify(mockTrace));
    noDraftTrace.llm_draft.draft = null;

    const noDraftRun = JSON.parse(JSON.stringify(mockRun));
    noDraftRun.steps[0].step_metadata.draft = null;

    const wrapper = await mountTraceView(noDraftTrace, noDraftRun);
    expect(wrapper.text()).toContain('NOT_VERIFIED');
    expect(wrapper.text()).toContain('Draft selection conditions unrecorded');
  });

  it('4. Missing verified specification renders NOT_VERIFIED status and unlinked notice', async () => {
    const noSpecRun = JSON.parse(JSON.stringify(mockRun));
    noSpecRun.detection_specification = null;

    const wrapper = await mountTraceView(mockTrace, noSpecRun);
    expect(wrapper.text()).toContain('NOT_VERIFIED');
    expect(wrapper.text()).toContain('Authoritative specification record unlinked');
  });

  it('5. Validator failure displays FLAGGED/FAILED without claiming automated repair', async () => {
    const failedSpecRun = JSON.parse(JSON.stringify(mockRun));
    failedSpecRun.detection_specification.validation_status = 'FLAGGED';

    const wrapper = await mountTraceView(mockTrace, failedSpecRun);
    expect(wrapper.text()).toContain('FLAGGED');
    // Enforce no automated repair claims in DOM
    expect(wrapper.text()).not.toContain('automatically repaired');
    expect(wrapper.text()).not.toContain('autonomous repair');
    expect(wrapper.text()).toContain('The validator rejects invalid drafts and does not perform autonomous heuristic repair');
  });

  it('6. Missing evidence references marks comparison NOT_VERIFIED or empty RETAINED', async () => {
    const noEvTrace = JSON.parse(JSON.stringify(mockTrace));
    noEvTrace.llm_draft.draft.evidence_ids = [];
    noEvTrace.llm_draft.draft_evidence_ids = [];

    const noEvRun = JSON.parse(JSON.stringify(mockRun));
    noEvRun.detection_specification.selection_conditions.forEach((c: any) => (c.evidence_ids = []));

    const wrapper = await mountTraceView(noEvTrace, noEvRun);
    expect(wrapper.text()).toContain('Explicitly recorded 0 top-level evidence references');
  });

  it('7. Navigation links use real persisted IDs rather than hardcoded mock strings', async () => {
    const wrapper = await mountTraceView();
    const html = wrapper.html();

    expect(html).toContain('run-test-uuid-42');
    expect(html).toContain('rule-test-uuid-42');
    expect(html).toContain('TICKET-LLM-001');

    // Never use mock example strings
    expect(html).not.toContain('SPEC-AUTH-001');
    expect(html).not.toContain('RLE-SIG-1248');
  });

  it('8. Exposes analytical contribution to subsequent stage and scientific limitations for Retrieval and KG', async () => {
    const wrapper = await mountTraceView();
    expect(wrapper.text()).toContain('Supplies ranked candidate CTI evidence items');
    expect(wrapper.text()).toContain('Lexical (BM25) and semantic (dense) retrieval scores');
    expect(wrapper.text()).toContain('Provides 2-hop relational ontology nodes');
    expect(wrapper.text()).toContain('Graph traversal counts represent structural ontology hops');
  });

  it('9. GenerationRunDetailView: Completed run does not infer ACTIVE catalog status when unrecorded', async () => {
    const fullCompletedRun: GenerationRunResponse = {
      ...mockRun,
      status: 'COMPLETED',
      steps: [
        { id: '1', generation_run_id: 'run-test-uuid-42', stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:00Z' },
        { id: '2', generation_run_id: 'run-test-uuid-42', stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:01Z' },
        { id: '3', generation_run_id: 'run-test-uuid-42', stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:01Z' },
        { id: '4', generation_run_id: 'run-test-uuid-42', stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:02Z' },
        { id: '5', generation_run_id: 'run-test-uuid-42', stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:02Z' },
        { id: '6', generation_run_id: 'run-test-uuid-42', stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:03Z' },
        { id: '7', generation_run_id: 'run-test-uuid-42', stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:03Z' },
        { id: '8', generation_run_id: 'run-test-uuid-42', stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: { draft: {} }, created_at: '2026-11-05T12:00:03Z' },
        { id: '9', generation_run_id: 'run-test-uuid-42', stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:04Z' },
        { id: '10', generation_run_id: 'run-test-uuid-42', stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:04Z' },
        { id: '11', generation_run_id: 'run-test-uuid-42', stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:04Z' },
        {
          id: '12',
          generation_run_id: 'run-test-uuid-42',
          stage_name: 'RULE_READY',
          step_order: 12,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 1,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            registered_rule_id: 'rule-test-uuid-42',
            // catalog_status intentionally omitted
          },
          created_at: '2026-11-05T12:00:05Z',
        },
      ],
    };

    vi.spyOn(generationService, 'get').mockResolvedValue(fullCompletedRun);
    vi.spyOn(generationService, 'listRuns').mockResolvedValue({
      items: [fullCompletedRun],
      total: 1,
      limit: 10,
      offset: 0,
    });

    await router.push(`/generation-runs/${fullCompletedRun.id}`);
    await router.isReady();

    const genStore = useGenerationRunsStore();
    genStore.currentRun = fullCompletedRun;

    const wrapper = mount(GenerationRunDetailView, {
      global: {
        plugins: [router],
        stubs: {
          PageHero: { template: '<div><slot/></div>' },
          PanelCard: { template: '<div><slot/></div>' },
          StatusBadge: { template: '<span>{{ $attrs.status }}</span>' },
          CodeViewer: { template: '<pre>{{ $attrs.content }}</pre>' },
          PipelineStepper: { template: '<div class="stepper"/>' },
        },
      },
    });

    await flushPromises();
    expect(wrapper.text()).toContain('STATUS: NOT_RECORDED');
    expect(wrapper.text()).not.toContain('STATUS: ACTIVE');
  });

  const fullCanonical12Run: GenerationRunResponse = {
    ...mockRun,
    status: 'COMPLETED',
    rule_id: 'rule-test-uuid-42',
    rule_yaml: 'id: rule-test-uuid-42\ntitle: Grounded Detection Rule for powershell.exe\n',
    steps: [
      { id: '1', generation_run_id: 'run-test-uuid-42', stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:00Z' },
      { id: '2', generation_run_id: 'run-test-uuid-42', stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:01Z' },
      { id: '3', generation_run_id: 'run-test-uuid-42', stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:01Z' },
      { id: '4', generation_run_id: 'run-test-uuid-42', stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:02Z' },
      { id: '5', generation_run_id: 'run-test-uuid-42', stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:02Z' },
      { id: '6', generation_run_id: 'run-test-uuid-42', stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:03Z' },
      { id: '7', generation_run_id: 'run-test-uuid-42', stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: {}, created_at: '2026-11-05T12:00:03Z' },
      { id: '8', generation_run_id: 'run-test-uuid-42', stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: { draft: mockTrace.llm_draft.draft }, created_at: '2026-11-05T12:00:03Z' },
      { id: '9', generation_run_id: 'run-test-uuid-42', stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: { verified_spec_id: 'spec-test-uuid-42' }, created_at: '2026-11-05T12:00:04Z' },
      { id: '10', generation_run_id: 'run-test-uuid-42', stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: { rule_id: 'rule-test-uuid-42' }, created_at: '2026-11-05T12:00:04Z' },
      { id: '11', generation_run_id: 'run-test-uuid-42', stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: { pysigma_ast_status: 'PASS', schema_status: 'VALID' }, created_at: '2026-11-05T12:00:04Z' },
      { id: '12', generation_run_id: 'run-test-uuid-42', stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', execution_mode: 'EXECUTED', duration_ms: 1, source_artifact_path: null, source_artifact_sha256: null, step_metadata: { rule_id: 'rule-test-uuid-42', registered_rule_id: 'rule-test-uuid-42' }, created_at: '2026-11-05T12:00:05Z' },
    ],
  };

  it('10. Lineage & Association: verifyCanonicalStages rejects mismatched run association', () => {
    const invalidRun = JSON.parse(JSON.stringify(fullCanonical12Run));
    invalidRun.steps[0].generation_run_id = 'different-run-id';

    expect(() => {
      verifyCanonicalStages(invalidRun, 'run-test-uuid-42');
    }).toThrow(/Stage verification failed/);
  });

  it('11. Lineage & Association: verifyCanonicalStages rejects broken Stage 10/12 rule lineage', () => {
    const brokenLineageRun = JSON.parse(JSON.stringify(fullCanonical12Run));
    const st10 = brokenLineageRun.steps.find((s: any) => s.stage_name === 'RULE_COMPILED');
    if (st10) st10.step_metadata.rule_id = 'unrelated-rule-id';

    expect(() => {
      verifyCanonicalStages(brokenLineageRun, 'run-test-uuid-42');
    }).toThrow(/Stage 10 verification failed/);
  });

  it('12. Lineage & Association: verifyCanonicalStages rejects missing Stage 11 conformance', () => {
    const missingConformanceRun = JSON.parse(JSON.stringify(fullCanonical12Run));
    const st11 = missingConformanceRun.steps.find((s: any) => s.stage_name === 'RULE_VALIDATED');
    if (st11) st11.step_metadata = {};

    expect(() => {
      verifyCanonicalStages(missingConformanceRun, 'run-test-uuid-42');
    }).toThrow(/Stage 11 verification failed/);
  });
});
