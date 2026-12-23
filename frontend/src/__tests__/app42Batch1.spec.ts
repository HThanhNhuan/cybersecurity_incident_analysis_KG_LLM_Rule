import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';

import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';

// Comprehensive 12-stage mock run fixture with authoritative evidence metadata
const mock12StageRun: GenerationRunResponse = {
  id: 'run-app42-001',
  ticket_id: 'TC-001',
  ticket_business_id: 'TKT-8841',
  logical_rule_id: 'LR-WIN-PS-001',
  mode: 'LIVE_GENERATION',
  status: 'COMPLETED',
  current_stage: 'RULE_READY',
  research_checkpoint: 'f38dd00',
  authoritative_case_id: 'case_01_powershell_encoded',
  generation_architecture: 'KG_ASSISTED',
  error_code: null,
  safe_error_message: null,
  started_at: '2026-11-05T12:00:00Z',
  completed_at: '2026-11-05T12:00:04Z',
  rule_id: 'rule-live-uuid-001',
  rule_yaml: 'title: Suspicious Encoded PowerShell\nstatus: test\ndetection:\n  selection:\n    CommandLine|contains: -enc\n  condition: selection',
  steps: [
    {
      id: 'step-1',
      generation_run_id: 'run-app42-001',
      stage_name: 'CREATED',
      step_order: 1,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 10,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {},
      created_at: '2026-11-05T12:00:00Z',
    },
    {
      id: 'step-2',
      generation_run_id: 'run-app42-001',
      stage_name: 'TICKET_INGESTED',
      step_order: 2,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 15,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        observables_count: 2,
        observable_types: ['process', 'command_line'],
        severity: 'HIGH',
        observable_summaries: [
          { type: 'process', normalized_value: 'powershell.exe', role: 'target' },
          { type: 'command_line', normalized_value: '-EncodedCommand', role: 'target' },
        ],
        quality_gate_result: { passed: true, confidence: 0.98 },
      },
      created_at: '2026-11-05T12:00:00Z',
    },
    {
      id: 'step-3',
      generation_run_id: 'run-app42-001',
      stage_name: 'ENRICHMENT_COMPLETED',
      step_order: 3,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 30,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        grounded_evidence_count: 5,
        grounded_entities_count: 3,
        grounded_attacks_count: 1,
        attack_technique_ids: ['T1059.001'],
        canonical_entity_ids: ['entity:powershell', 'entity:encoded_command'],
      },
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-4',
      generation_run_id: 'run-app42-001',
      stage_name: 'RETRIEVAL_COMPLETED',
      step_order: 4,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 60,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        retrieved_count: 2,
        retrieval_mode: 'HYBRID_RRF',
        top_evidence_ids: ['EVD-001', 'EVD-002'],
        items: [
          {
            rank: 1,
            evidence_id: 'EVD-001',
            source_dataset: 'mitre_attack_v14',
            rrf_score: 0.0325,
            dense_score: 0.8912,
            bm25_score: 14.25,
            exact_match: true,
          },
          {
            rank: 2,
            evidence_id: 'EVD-002',
            source_dataset: 'sigma_corpus_2024',
            rrf_score: 0.0284,
            dense_score: 0.8124,
            bm25_score: 11.5,
            exact_match: false,
          },
        ],
      },
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-5',
      generation_run_id: 'run-app42-001',
      stage_name: 'KG_COMPLETED',
      step_order: 5,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 120,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        kg_expanded: true,
        kg_mode: '2_HOP_LOCAL',
        kg_contributed_to_fusion: true,
        kg_candidate_count: 2,
        kg_edge_count: 1,
        seed_ids: ['SEED-PS-01'],
        candidate_node_ids: ['NODE-ENC-CMD', 'NODE-EXEC-POLICY'],
        traversed_edges: [
          {
            source_node: 'powershell.exe',
            relation: 'uses_technique',
            target_node: 'T1059.001',
          },
        ],
      },
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-6',
      generation_run_id: 'run-app42-001',
      stage_name: 'FUSION_COMPLETED',
      step_order: 6,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 45,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        bundle_id: 'BUNDLE-LLM-001-ALPHA',
        candidate_count: 4,
        supporting_evidence_count: 2,
        supporting_evidence_ids: ['EVD-001', 'EVD-002'],
        secondary_evidence_ids: ['EVD-003'],
        provenance_summaries: [
          {
            sources: ['vector_retrieval', 'knowledge_graph'],
            count_by_source: {
              vector_retrieval: 2,
              knowledge_graph: 1,
            },
          },
        ],
      },
      created_at: '2026-11-05T12:00:02Z',
    },
    {
      id: 'step-7',
      generation_run_id: 'run-app42-001',
      stage_name: 'CONTEXT_BUILT',
      step_order: 7,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 25,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        evidence_items_count: 2,
        included_evidence_ids: ['EVD-001', 'EVD-002'],
        required_fields: ['CommandLine', 'Image'],
        required_log_sources: ['process_creation'],
        bounded_token_estimate: '480 tokens',
      },
      created_at: '2026-11-05T12:00:02Z',
    },
    {
      id: 'step-8',
      generation_run_id: 'run-app42-001',
      stage_name: 'DRAFT_GENERATED',
      step_order: 8,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 1250,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        provider_class: 'ControlledDemoLLMProvider',
        provider_mode: 'CONTROLLED_TEST_PROVIDER',
        model_identifier: 'deterministic-case-01',
        draft_title: 'Suspicious Encoded PowerShell Specification Draft',
        draft: {
          title: 'Suspicious Encoded PowerShell Execution Draft',
          detection_objective: 'Detect obfuscated powershell execution via base64 encoded arguments',
          rationale: 'Attackers use encoded commands to evade basic command-line inspection.',
          log_source: { category: 'process_creation', product: 'windows' },
          condition: 'selection and not filter',
          selection_conditions: [
            {
              selection_id: 'sel_cmd',
              field: 'CommandLine',
              operator: 'contains',
              value: '-enc',
              rationale: 'Base64 encoded parameter flag',
              evidence_ids: ['EVD-001'],
            },
          ],
          filters: [
            {
              filter_id: 'flt_admin',
              field: 'User',
              operator: 'equals',
              value: 'SYSTEM',
            },
          ],
          evidence_ids: ['EVD-001'],
        },
      },
      created_at: '2026-11-05T12:00:03Z',
    },
    {
      id: 'step-9',
      generation_run_id: 'run-app42-001',
      stage_name: 'SPEC_VERIFIED',
      step_order: 9,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 35,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        validation_status: 'VERIFIED',
        validated_confidence: 1.0,
        verified_spec_id: 'spec-auth-001-verified',
        spec_hash: '9f8e7d6c5b4a3210',
        public_validation_reasons: [
          'Predicates ground to observed process_creation schema.',
          'No hallucinated fields detected.',
        ],
      },
      created_at: '2026-11-05T12:00:03Z',
    },
    {
      id: 'step-10',
      generation_run_id: 'run-app42-001',
      stage_name: 'RULE_COMPILED',
      step_order: 10,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 40,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        rule_id: 'rule-live-uuid-001',
        sigma_level: 'high',
        artifact_hash: 'hash-compiled-sha256-abc',
      },
      created_at: '2026-11-05T12:00:03Z',
    },
    {
      id: 'step-11',
      generation_run_id: 'run-app42-001',
      stage_name: 'RULE_VALIDATED',
      step_order: 11,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 80,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        conformance_status: 'CONFORMANCE_VERIFIED',
        parser_status: 'PASS',
        schema_status: 'PASS',
        warning_count: 0,
        error_count: 0,
      },
      created_at: '2026-11-05T12:00:04Z',
    },
    {
      id: 'step-12',
      generation_run_id: 'run-app42-001',
      stage_name: 'RULE_READY',
      step_order: 12,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: null,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        rule_id: 'rule-live-uuid-001',
        logical_rule_id: 'LR-WIN-PS-001',
        version: 1,
        note: 'Rule readiness verified by external Sigma conformance validation',
      },
      created_at: '2026-11-05T12:00:04Z',
    },
  ],
  evidence_snapshot: {
    id: 'snap-001',
    generation_run_id: 'run-app42-001',
    bundle_id: 'BUNDLE-LLM-001-ALPHA',
    summary_json: {
      retrieved_count: 2,
      fusion_supporting_evidence_count: 2,
    },
    created_at: '2026-11-05T12:00:02Z',
  },
  detection_specification: {
    id: 'spec-auth-001-verified',
    generation_run_id: 'run-app42-001',
    title: 'Suspicious Encoded PowerShell Specification',
    validation_status: 'VERIFIED',
    validated_confidence: 1.0,
    attack_techniques: [{ attack_id: 'T1059.001', technique_name: 'PowerShell' }],
    log_source: { category: 'process_creation', product: 'windows' },
    selection_conditions: [
      {
        selection_id: 'sel_cmd',
        field: 'CommandLine',
        operator: 'contains',
        value: '-enc',
        evidence_ids: ['EVD-001'],
      },
    ],
    filters: [],
    condition: 'selection',
    spec_hash: '9f8e7d6c5b4a3210',
    generated_at: '2026-11-05T12:00:03Z',
  },
};

describe('APP-4.2 Batch 1: Analysis-First Scientific Evidence Presentation', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/generation-runs/:runId', component: GenerationRunDetailView },
        { path: '/rules/:ruleId', component: { template: '<div>Rule Detail</div>' } },
        { path: '/research/trace/:runId', component: { template: '<div>Trace Detail</div>' } },
      ],
    });
  });

  async function createWrapper(runData = mock12StageRun) {
    vi.spyOn(generationService, 'get').mockResolvedValue(runData);
    await router.push(`/generation-runs/${runData.id}`);
    await router.isReady();
    const wrapper = mount(GenerationRunDetailView, {
      global: { plugins: [router] },
    });
    await flushPromises();
    return wrapper;
  }

  // 1. Stage 4 Hybrid Retrieval Presentation
  it('1. renders hybrid retrieval candidate table with multi-modal scores (RRF, Dense, BM25) for Stage 4', async () => {
    const wrapper = await createWrapper();

    // Select Stage 4 in stepper
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'RETRIEVAL_COMPLETED', stageOrder: 4, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: RETRIEVAL_COMPLETED');
    expect(wrapper.text()).toContain('Hybrid Multi-Modal Evidence Retrieval');
    expect(wrapper.text()).toContain('HYBRID_RRF');
    expect(wrapper.text()).toContain('EVD-001');
    expect(wrapper.text()).toContain('EVD-002');
    expect(wrapper.text()).toContain('0.0325'); // RRF score
    expect(wrapper.text()).toContain('0.8912'); // Dense score
    expect(wrapper.text()).toContain('14.25');  // BM25 score
  });

  // 2. Stage 5 2-Hop Knowledge Graph Traversal
  it('2. renders traversed graph relationships in Source → Relation → Target format for Stage 5', async () => {
    const wrapper = await createWrapper();

    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'KG_COMPLETED', stageOrder: 5, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: KG_COMPLETED');
    expect(wrapper.text()).toContain('2-Hop Knowledge Graph Traversal & Expansion');
    expect(wrapper.text()).toContain('powershell.exe');
    expect(wrapper.text()).toContain('uses_technique');
    expect(wrapper.text()).toContain('T1059.001');
    expect(wrapper.text()).toContain('NODE-ENC-CMD');
  });

  // 3. Stage 6 Fusion Evidence & Delineation Note
  it('3. renders fusion supporting evidence IDs and scientific delineation note for Stage 6', async () => {
    const wrapper = await createWrapper();

    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'FUSION_COMPLETED', stageOrder: 6, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: FUSION_COMPLETED');
    expect(wrapper.text()).toContain('Multi-Source Evidence Fusion & Deduplication');
    expect(wrapper.text()).toContain('BUNDLE-LLM-001-ALPHA');
    expect(wrapper.text()).toContain('EVD-001');
    expect(wrapper.text()).toContain('EVD-002');
    expect(wrapper.text()).toContain('vector_retrieval:');
    expect(wrapper.text()).toContain('Scientific Note: Fusion selects and organizes supporting evidence for context construction. Selection does not independently establish factual correctness.');
  });

  // 4. Stage 7 Context Assembly & Prompt Boundary Note
  it('4. displays required telemetry fields, log sources, and prompt boundary disclosure for Stage 7', async () => {
    const wrapper = await createWrapper();

    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'CONTEXT_BUILT', stageOrder: 7, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: CONTEXT_BUILT');
    expect(wrapper.text()).toContain('REQUIRED TELEMETRY FIELDS');
    expect(wrapper.text()).toContain('CommandLine');
    expect(wrapper.text()).toContain('REQUIRED LOG SOURCES');
    expect(wrapper.text()).toContain('process_creation');
    expect(wrapper.text()).toContain('Full serialized prompt is not persisted in database');
  });

  // 5. Stage 8 Unverified Draft Analysis-First Presentation
  it('5. renders 3 distinct sections (A: AI Analysis, B: Detection Logic, C: Evidence References) for Stage 8', async () => {
    const wrapper = await createWrapper();

    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'DRAFT_GENERATED', stageOrder: 8, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: DRAFT_GENERATED');
    // Warning badge
    expect(wrapper.text()).toContain('UNVERIFIED — Proposed by generation provider before deterministic validation');
    // Section A: Provider mode and model
    expect(wrapper.text()).toContain('Controlled Demonstration Provider');
    expect(wrapper.text()).toContain('deterministic-case-01');
    expect(wrapper.text()).toContain('Detect obfuscated powershell execution');
    // Section B: Selection conditions & condition logic
    expect(wrapper.text()).toContain('sel_cmd');
    expect(wrapper.text()).toContain('selection and not filter');
    expect(wrapper.text()).toContain('flt_admin');
    // Section C: Cited evidence IDs
    expect(wrapper.text()).toContain('Section C: Source Evidence References');
    expect(wrapper.text()).toContain('EVD-001');
  });

  // 6. Stage 9 Specification Verification Progression
  it('6. renders 3-step progression flow and authorized specification details for Stage 9', async () => {
    const wrapper = await createWrapper();

    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'SPEC_VERIFIED', stageOrder: 9, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: SPEC_VERIFIED');
    expect(wrapper.text()).toContain('1. LLM Proposed Draft');
    expect(wrapper.text()).toContain('2. Deterministic Spec Validator');
    expect(wrapper.text()).toContain('3. Authorized Specification');
    expect(wrapper.text()).toContain('100.0%');
    expect(wrapper.text()).toContain('spec-auth-001-verified');
    expect(wrapper.text()).toContain('Predicates ground to observed process_creation schema');
  });

  // 7. Authoritative Detection Spec Preview Tab
  it('7. renders Detection Spec tab with structured log source and selection conditions', async () => {
    const wrapper = await createWrapper();

    // Click 'Detection Spec' tab
    const tabs = wrapper.findAll('button.preview-tab');
    const specTab = tabs.find((t) => t.text().includes('Detection Spec'));
    expect(specTab).toBeDefined();
    await specTab?.trigger('click');
    await flushPromises();

    expect(wrapper.find('.spec-tab-pane').exists()).toBe(true);
    expect(wrapper.text()).toContain('Suspicious Encoded PowerShell Specification');
    expect(wrapper.text()).toContain('process_creation');
    expect(wrapper.text()).toContain('T1059.001');
    expect(wrapper.text()).toContain('sel_cmd');
    expect(wrapper.text()).toContain('-enc');
  });

  // 8. Collapsible Raw Step Metadata CodeViewer
  it('8. toggles raw metadata JSON CodeViewer on demand', async () => {
    const wrapper = await createWrapper();

    // Select Stage 4
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'RETRIEVAL_COMPLETED', stageOrder: 4, status: 'SUCCESS' });
    await flushPromises();

    const toggleBtn = wrapper.find('button.toggle-raw-btn');
    expect(toggleBtn.exists()).toBe(true);
    expect(toggleBtn.text()).toContain('View Raw Step Metadata (JSON)');

    // Click to expand
    await toggleBtn.trigger('click');
    await flushPromises();

    expect(toggleBtn.text()).toContain('Hide Raw Step Metadata');
    const rawViewer = wrapper.findAllComponents({ name: 'CodeViewer' }).find(c => c.props('fileName') === 'step_metadata.json');
    expect(rawViewer).toBeDefined();
    expect(rawViewer?.props('content')).toContain('"retrieval_mode": "HYBRID_RRF"');
  });

  // 9. Graceful fallback on missing/null metadata
  it('9. renders safe non-crashing fallback UI when step_metadata is empty or null', async () => {
    const emptyMetaRun: GenerationRunResponse = {
      ...mock12StageRun,
      steps: mock12StageRun.steps.map(s => ({ ...s, step_metadata: null })),
    };
    const wrapper = await createWrapper(emptyMetaRun);

    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'RETRIEVAL_COMPLETED', stageOrder: 4, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Stage Inspector: RETRIEVAL_COMPLETED');
    expect(wrapper.text()).toContain('No evidence candidates recorded');
  });
});
