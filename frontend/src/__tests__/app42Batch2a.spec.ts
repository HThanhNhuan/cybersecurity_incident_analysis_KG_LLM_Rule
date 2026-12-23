import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createRouter, createWebHistory } from 'vue-router';
import { createPinia, setActivePinia } from 'pinia';
import path from 'path';
import { execFileSync } from 'child_process';
import ResearchTraceDetailView from '@/views/ResearchTraceDetailView.vue';
import { generationService } from '@/services/generationService';
import { useResearchStore } from '@/stores/research';
import type { GenerationRunResponse } from '@/types/generation';
import type { ResearchIntegrationTrace } from '@/types/research';

// Import rehearsal module
const rehearsalModule = require('../../../scripts/rehearse_app4_demo.cjs');

// Mock routes
const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/research/trace/:runId', component: ResearchTraceDetailView },
    { path: '/generation-runs/:runId', component: { template: '<div>Run</div>' } },
    { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
    { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
    { path: '/tickets', component: { template: '<div>Tickets</div>' } },
    { path: '/research', component: { template: '<div>Research</div>' } },
  ],
});

const baseMockTrace: ResearchIntegrationTrace = {
  trace_version: '1.0.0',
  generation_run_id: 'run-batch2a-test-uuid',
  ticket_id: 'TICKET-LLM-001',
  mode: 'LIVE_GENERATION',
  generation_architecture: 'TWO_HOP_KG_FUSION',
  generation_run_status: 'COMPLETED',
  created_at: '2026-11-15T08:00:00Z',
  st1: {
    quality_gate_result: { gate_passed: true },
    observable_count: 2,
    observable_types: ['command_line'],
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
    top_evidence_ids: ['EV-001'],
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
    candidate_node_ids: ['ENT-001', 'ENT-002'],
    discovered_evidence_ids: ['EV-001'],
    path_count: 1,
    edge_count: 1,
    bounded_hop_depth: 2,
    path_explanations: ['ENT-001 executes powershell'],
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
    draft_title: 'PowerShell Encoded Command Execution',
    draft_evidence_ids: ['EV-001'],
    draft_attack_technique_ids: ['T1059.001'],
    draft: {
      title: 'PowerShell Encoded Command Execution',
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
    verified_spec_id: 'spec-batch2a-test-uuid',
  },
  sigma: {
    rule_id: 'rule-batch2a-test-uuid',
    logical_rule_id: 'LR-DEMO-RUN-001',
    version: 1,
    status: 'ACTIVE',
    sigma_title: 'PowerShell Encoded Command Execution',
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

const baseMockRun: GenerationRunResponse = {
  id: 'run-batch2a-test-uuid',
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
      generation_run_id: 'run-batch2a-test-uuid',
      stage_name: 'DRAFT_GENERATED',
      step_order: 8,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 250,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        draft: baseMockTrace.llm_draft.draft,
        provider_class: 'ControlledDemoLLMProvider',
      },
      created_at: '2026-11-15T08:00:03Z',
    },
    {
      id: 'step-9',
      generation_run_id: 'run-batch2a-test-uuid',
      stage_name: 'SPEC_VERIFIED',
      step_order: 9,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 120,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        verified_spec_id: 'spec-batch2a-test-uuid',
      },
      created_at: '2026-11-15T08:00:04Z',
    },
  ],
  evidence_snapshot: null,
  detection_specification: {
    id: 'spec-batch2a-test-uuid',
    generation_run_id: 'run-batch2a-test-uuid',
    title: 'PowerShell Encoded Command Execution',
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
  rule_id: 'rule-batch2a-test-uuid',
  logical_rule_id: 'LR-DEMO-RUN-001',
  rule_yaml: 'id: rule-batch2a-test-uuid\ntitle: PowerShell Encoded Command Execution\n',
};

describe('APP-4.2 Batch 2A: Rehearsal Syntax Fix & Scientific Comparison Integrity', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.clearAllMocks();
  });

  async function mountTrace(traceData = baseMockTrace, runData = baseMockRun) {
    const testRunId = `run-batch2a-${Math.random().toString(36).substring(2, 9)}`;
    const clonedTrace = JSON.parse(JSON.stringify(traceData));
    const clonedRun = JSON.parse(JSON.stringify(runData));

    clonedTrace.generation_run_id = testRunId;
    clonedRun.id = testRunId;
    if (clonedRun.detection_specification && runData.detection_specification?.generation_run_id === baseMockRun.id) {
      clonedRun.detection_specification.generation_run_id = testRunId;
    }
    if (clonedRun.steps) {
      clonedRun.steps.forEach((s: any) => {
        if (s.generation_run_id === baseMockRun.id) {
          s.generation_run_id = testRunId;
        }
      });
    }

    vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(clonedTrace);
    vi.spyOn(generationService, 'get').mockResolvedValue(clonedRun);

    const store = useResearchStore();
    store.trace = clonedTrace;

    await router.push(`/research/trace/${testRunId}`);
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

  // 1. Rehearsal syntax check passes with exit code 0 and exports runInteractiveScreen4Audit
  it('1. Rehearsal syntax check passes with exit code 0 and exports runInteractiveScreen4Audit', () => {
    const scriptPath = path.resolve(__dirname, '../../../scripts/rehearse_app4_demo.cjs');
    expect(() => {
      execFileSync(process.execPath, ['--check', scriptPath]);
    }).not.toThrow();

    expect(typeof rehearsalModule.runInteractiveScreen4Audit).toBe('function');
    expect(typeof rehearsalModule.verifyCanonicalStages).toBe('function');
  });

  // 2. Specification comparison correctly identifies missing logsource product as RECORDED_DIFFERENCE (not matching)
  it('2. Specification comparison correctly identifies missing logsource product as RECORDED_DIFFERENCE', async () => {
    const trace = JSON.parse(JSON.stringify(baseMockTrace));
    trace.llm_draft.draft.log_source = { category: 'process_creation' }; // missing product

    const run = JSON.parse(JSON.stringify(baseMockRun));
    run.detection_specification.log_source = { category: 'process_creation', product: 'windows' };

    const wrapper = await mountTrace(trace, run);
    expect(wrapper.text()).toContain('Target Log Source');
    expect(wrapper.text()).toContain('RECORDED_DIFFERENCE');
    expect(wrapper.text()).toContain('Recorded difference in log source definition');
    expect(wrapper.text()).toContain('draft has category: process_creation vs specification category: process_creation, product: windows');
  });

  // 3. Specification comparison correctly identifies different evidence IDs with identical field/operator/value as RECORDED_DIFFERENCE
  it('3. Specification comparison correctly identifies different evidence IDs with identical field/operator/value as RECORDED_DIFFERENCE', async () => {
    const trace = JSON.parse(JSON.stringify(baseMockTrace));
    trace.llm_draft.draft.selection_conditions = [
      { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['EV-001'] },
    ];

    const run = JSON.parse(JSON.stringify(baseMockRun));
    run.detection_specification.selection_conditions = [
      { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['EV-002'] },
    ];

    const wrapper = await mountTrace(trace, run);
    expect(wrapper.text()).toContain('Selection Conditions');
    expect(wrapper.text()).toContain('RECORDED_DIFFERENCE');
    expect(wrapper.text()).toContain("evidence citation mismatch: 'EV-001' vs 'EV-002'");
  });

  // 4. Specification comparison correctly identifies different selection IDs as RECORDED_DIFFERENCE
  it('4. Specification comparison correctly identifies different selection IDs as RECORDED_DIFFERENCE', async () => {
    const trace = JSON.parse(JSON.stringify(baseMockTrace));
    trace.llm_draft.draft.selection_conditions = [
      { selection_id: 'sel_draft_image', field: 'Image', operator: 'endswith', value: 'powershell.exe', evidence_ids: ['EV-001'] },
    ];

    const run = JSON.parse(JSON.stringify(baseMockRun));
    run.detection_specification.selection_conditions = [
      { selection_id: 'sel_spec_image', field: 'Image', operator: 'endswith', value: 'powershell.exe', evidence_ids: ['EV-001'] },
    ];

    const wrapper = await mountTrace(trace, run);
    expect(wrapper.text()).toContain('Selection Conditions');
    expect(wrapper.text()).toContain('RECORDED_DIFFERENCE');
    expect(wrapper.text()).toContain("selection_id mismatch: 'sel_draft_image' vs 'sel_spec_image'");
  });

  // 5. Specification comparison correctly identifies different exclusion filters as RECORDED_DIFFERENCE
  it('5. Specification comparison correctly identifies different exclusion filters as RECORDED_DIFFERENCE', async () => {
    const trace = JSON.parse(JSON.stringify(baseMockTrace));
    trace.llm_draft.draft.filters = [
      { filter_id: 'filt_user', field: 'User', operator: 'equals', value: 'SYSTEM', evidence_ids: [] },
    ];

    const run = JSON.parse(JSON.stringify(baseMockRun));
    run.detection_specification.filters = [
      { filter_id: 'filt_user', field: 'User', operator: 'equals', value: 'NETWORK SERVICE', evidence_ids: [] },
    ];

    const wrapper = await mountTrace(trace, run);
    expect(wrapper.text()).toContain('Exclusion Filters');
    expect(wrapper.text()).toContain('RECORDED_DIFFERENCE');
    expect(wrapper.text()).toContain('Recorded difference in exclusion filters (predicate mismatch)');
  });

  // 6. Missing arrays vs. explicitly empty arrays are handled correctly (missing = NOT_VERIFIED, empty = RETAINED or 0)
  it('6. Missing arrays vs. explicitly empty arrays are handled correctly', async () => {
    // Explicitly empty arrays -> RETAINED
    const traceEmpty = JSON.parse(JSON.stringify(baseMockTrace));
    traceEmpty.llm_draft.draft.filters = [];
    const runEmpty = JSON.parse(JSON.stringify(baseMockRun));
    runEmpty.detection_specification.filters = [];

    const wrapperEmpty = await mountTrace(traceEmpty, runEmpty);
    expect(wrapperEmpty.text()).toContain('0 filters (explicit empty array)');
    expect(wrapperEmpty.text()).toContain('Explicitly recorded 0 exclusion filters in draft and authorized specification');

    // Missing array (undefined) -> NOT_VERIFIED
    const traceMissing = JSON.parse(JSON.stringify(baseMockTrace));
    delete traceMissing.llm_draft.draft.filters;
    const runMissing = JSON.parse(JSON.stringify(baseMockRun));

    const wrapperMissing = await mountTrace(traceMissing, runMissing);
    expect(wrapperMissing.text()).toContain('NOT_VERIFIED');
    expect(wrapperMissing.text()).toContain('Draft exclusion filters unrecorded');
  });

  // 7. Draft and spec from different generation runs triggers lineage error and displays NOT_VERIFIED
  it('7. Draft and spec from different generation runs triggers lineage error and displays NOT_VERIFIED', async () => {
    const trace = JSON.parse(JSON.stringify(baseMockTrace));

    const runMismatched = JSON.parse(JSON.stringify(baseMockRun));
    runMismatched.detection_specification.generation_run_id = 'unrelated-foreign-run-uuid';

    const wrapper = await mountTrace(trace, runMismatched);
    expect(wrapper.text()).toContain("Lineage Error: Specification belongs to run 'unrelated-foreign-run-uuid'");
    expect(wrapper.text()).toContain('NOT_VERIFIED');
  });

  // 8. Validator failure (validation_status: 'FAILED') is displayed as FLAGGED/FAILED or NOT_VERIFIED without claiming validator repaired the draft
  it('8. Validator failure is displayed as FLAGGED/FAILED without claiming validator repaired the draft', async () => {
    const runFailed = JSON.parse(JSON.stringify(baseMockRun));
    runFailed.detection_specification.validation_status = 'FAILED';

    const wrapper = await mountTrace(baseMockTrace, runFailed);
    expect(wrapper.text()).toContain('FLAGGED/FAILED');
    expect(wrapper.text()).toContain("Specification validation status is 'FAILED', not 'VERIFIED'");
    expect(wrapper.text()).not.toContain('repaired the draft');
    expect(wrapper.text()).not.toContain('autonomous repair');
  });

  // 9. Differences between draft and specification are reported as differences without claiming the validator repaired them
  it('9. Differences between draft and specification are reported neutrally without claiming validator repair', async () => {
    const diffRun = JSON.parse(JSON.stringify(baseMockRun));
    diffRun.detection_specification.title = 'Authorized Rewritten Title';

    const wrapper = await mountTrace(baseMockTrace, diffRun);
    expect(wrapper.text()).toContain('RECORDED_DIFFERENCE');
    expect(wrapper.text()).toContain('Recorded difference between proposed draft title and authorized specification');
    expect(wrapper.text()).toContain('The validator rejects invalid drafts and does not perform autonomous heuristic repair');
    expect(wrapper.text()).not.toContain('repaired title');
  });

  // 10. Stage numbering and labels align with the canonical 12-stage workflow across the stepper and section headers
  it('10. Stage numbering and labels align with the canonical 12-stage workflow across the stepper and section headers', async () => {
    const wrapper = await mountTrace();
    const text = wrapper.text();

    // Check Stepper workflow stage labels
    expect(text).toContain('Workflow Stages 1–2: ST-1 Ingestion & Quality Gate');
    expect(text).toContain('Workflow Stage 3: Normalization & Entities');
    expect(text).toContain('Workflow Stage 4: Hybrid CTI Retrieval');
    expect(text).toContain('Workflow Stage 5: Runtime KG Traversal');
    expect(text).toContain('Workflow Stage 6: Multi-Source Evidence Fusion');
    expect(text).toContain('Workflow Stage 7: Context Grounding');
    expect(text).toContain('Workflow Stage 7: Context Assembly');
    expect(text).toContain('Prompt Compilation (Inter-stage)');
    expect(text).toContain('Workflow Stage 8: LLM Detection Draft');
    expect(text).toContain('Workflow Stage 9: Specification Verification');
    expect(text).toContain('Workflow Stage 10: Deterministic Sigma Compiler');
    expect(text).toContain('Workflow Stage 11: Multi-Gate pySigma Conformance');

    // Check PanelCard titles
    expect(text).toContain('Workflow Stages 1–2: Ticket Ingestion & Quality Gate (st1)');
    expect(text).toContain('Workflow Stage 3: Normalization & Entities (st2)');
    expect(text).toContain('Workflow Stage 4: Hybrid CTI Retrieval (BM25 + Dense + RRF)');
    expect(text).toContain('Workflow Stage 5: Runtime Knowledge Graph Traversal & Path Discovery');
    expect(text).toContain('Workflow Stage 6: Multi-Source Evidence Fusion');
    expect(text).toContain('Workflow Stage 7: Context Grounding Requirements');
    expect(text).toContain('Workflow Stage 7: Detection Context Assembly');
    expect(text).toContain('Prompt Compilation: Architectural Position (Inter-stage)');
    expect(text).toContain('Workflow Stage 8: LLM Detection Draft Response Metadata');
    expect(text).toContain('Workflow Stage 9: DetectionSpec Deterministic Validation');
    expect(text).toContain('Workflow Stage 10: Deterministic Sigma Compilation');
    expect(text).toContain('Workflow Stage 11: Multi-Gate pySigma Conformance');
  });
});
