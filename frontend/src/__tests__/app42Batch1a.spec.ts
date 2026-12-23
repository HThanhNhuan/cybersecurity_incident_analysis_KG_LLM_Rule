import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';

import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';

// Import canonical verification logic from rehearsal script
const { verifyCanonicalStages } = require('../../../scripts/rehearse_app4_demo.cjs');

describe('APP-4.2 Batch 1A: Scientific Integrity & Strict Rehearsal Verification', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
        { path: '/generation-runs/:runId', component: GenerationRunDetailView },
        { path: '/cases', component: { template: '<div>Cases</div>' } },
        { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
        { path: '/research/trace/:runId', component: { template: '<div>Trace</div>' } },
      ],
    });
    router.push('/generation-runs/run-test-001');
    vi.clearAllMocks();
  });

  const baseRun: GenerationRunResponse = {
    id: 'run-test-001',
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
    rule_yaml: 'title: Test Rule\nstatus: test',
    detection_specification: {
      id: 'spec-001',
      generation_run_id: 'run-test-001',
      title: 'Test Spec',
      validation_status: 'VERIFIED',
      validated_confidence: 0.95,
      attack_techniques: [],
      log_source: { category: 'process_creation', product: 'windows' },
      selection_conditions: [],
      filters: [],
      condition: 'selection',
      spec_hash: 'hash-001',
      generated_at: '2026-11-05T12:00:03Z',
    },
    evidence_snapshot: null,
    steps: [
      {
        id: 's-1',
        generation_run_id: 'run-test-001',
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
        id: 's-2',
        generation_run_id: 'run-test-001',
        stage_name: 'TICKET_INGESTED',
        step_order: 2,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 15,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {},
        created_at: '2026-11-05T12:00:00Z',
      },
      {
        id: 's-3',
        generation_run_id: 'run-test-001',
        stage_name: 'ENRICHMENT_COMPLETED',
        step_order: 3,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 30,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {},
        created_at: '2026-11-05T12:00:01Z',
      },
      {
        id: 's-4',
        generation_run_id: 'run-test-001',
        stage_name: 'RETRIEVAL_COMPLETED',
        step_order: 4,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 60,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {},
        created_at: '2026-11-05T12:00:01Z',
      },
      {
        id: 's-5',
        generation_run_id: 'run-test-001',
        stage_name: 'KG_COMPLETED',
        step_order: 5,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 120,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {},
        created_at: '2026-11-05T12:00:02Z',
      },
      {
        id: 's-6',
        generation_run_id: 'run-test-001',
        stage_name: 'FUSION_COMPLETED',
        step_order: 6,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 45,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {},
        created_at: '2026-11-05T12:00:02Z',
      },
      {
        id: 's-7',
        generation_run_id: 'run-test-001',
        stage_name: 'CONTEXT_BUILT',
        step_order: 7,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 25,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {},
        created_at: '2026-11-05T12:00:02Z',
      },
      {
        id: 's-8',
        generation_run_id: 'run-test-001',
        stage_name: 'DRAFT_GENERATED',
        step_order: 8,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 1250,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {
          draft: {
            title: 'Test Proposed Draft',
            detection_objective: 'Detect test artifact',
            selection_conditions: [],
            condition: 'selection',
          },
        },
        created_at: '2026-11-05T12:00:03Z',
      },
      {
        id: 's-9',
        generation_run_id: 'run-test-001',
        stage_name: 'SPEC_VERIFIED',
        step_order: 9,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 35,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {
          verified_spec_id: 'spec-001',
          validation_status: 'VERIFIED',
        },
        created_at: '2026-11-05T12:00:03Z',
      },
      {
        id: 's-10',
        generation_run_id: 'run-test-001',
        stage_name: 'RULE_COMPILED',
        step_order: 10,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 40,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {
          rule_id: 'rule-live-uuid-001',
        },
        created_at: '2026-11-05T12:00:03Z',
      },
      {
        id: 's-11',
        generation_run_id: 'run-test-001',
        stage_name: 'RULE_VALIDATED',
        step_order: 11,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 80,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {
          pysigma_ast_status: 'PASS',
          schema_status: 'VALID',
        },
        created_at: '2026-11-05T12:00:04Z',
      },
      {
        id: 's-12',
        generation_run_id: 'run-test-001',
        stage_name: 'RULE_READY',
        step_order: 12,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 5,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: {
          registered_rule_id: 'rule-live-uuid-001',
          catalog_status: 'ACTIVE',
        },
        created_at: '2026-11-05T12:00:04Z',
      },
    ],
  };

  async function createWrapper(runData: GenerationRunResponse) {
    vi.spyOn(generationService, 'get').mockResolvedValue(runData);
    await router.push(`/generation-runs/${runData.id}`);
    await router.isReady();

    const wrapper = mount(GenerationRunDetailView, {
      global: {
        plugins: [router],
        stubs: {
          CodeViewer: true,
          PanelCard: {
            props: ['title', 'subtitle', 'highlight'],
            template: '<div class="panel-card"><slot /></div>',
          },
          StatusBadge: {
            props: ['status', 'size'],
            template: '<span class="status-badge">{{ status }}</span>',
          },
          RouterLink: {
            props: ['to'],
            template: '<a><slot /></a>',
          },
        },
      },
    });

    await flushPromises();
    return wrapper;
  }

  // 1. Missing Stage 9 confidence never displays 100%
  it('1. missing Stage 9 confidence never displays 100%', async () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    const st9 = run.steps.find((s: any) => s.stage_name === 'SPEC_VERIFIED');
    delete st9.step_metadata.validated_confidence;

    const wrapper = await createWrapper(run);
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'SPEC_VERIFIED', stageOrder: 9, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('100.0%');
  });

  // 2. Missing provider does not display a fictitious provider name
  it('2. missing provider does not display a fictitious provider name', async () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    const st8 = run.steps.find((s: any) => s.stage_name === 'DRAFT_GENERATED');
    st8.step_metadata = {
      draft: {
        title: 'Draft without provider',
        detection_objective: 'Obj',
        condition: 'sel',
      },
    };

    const wrapper = await createWrapper(run);
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'DRAFT_GENERATED', stageOrder: 8, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).not.toContain('ControlledDemoLLMProvider');
    expect(wrapper.text()).not.toContain('deterministic-offline-model');
    expect(wrapper.text()).toContain('UNKNOWN');
    expect(wrapper.text()).toContain('NOT_RECORDED');
  });

  // 3. Missing Quality Gate does not display PASS
  it('3. missing Quality Gate does not display PASS', async () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    const st2 = run.steps.find((s: any) => s.stage_name === 'TICKET_INGESTED');
    delete st2.step_metadata.quality_gate_result;

    const wrapper = await createWrapper(run);
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'TICKET_INGESTED', stageOrder: 2, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('Quality Gate: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('Quality Gate: PASSED');
  });

  // 4. Missing issue metadata does not display 0 issues
  it('4. missing issue metadata does not display 0 issues', async () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    const st11 = run.steps.find((s: any) => s.stage_name === 'RULE_VALIDATED');
    st11.step_metadata = {
      pysigma_ast_status: 'PASS',
      schema_status: 'VALID',
    }; // no issues or error_count

    const wrapper = await createWrapper(run);
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'RULE_VALIDATED', stageOrder: 11, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).not.toContain('0 issues');
    expect(wrapper.text()).toContain('NOT_RECORDED');
  });

  // 5. Missing rule metadata does not display fabricated rule IDs
  it('5. missing rule metadata does not display fabricated rule IDs', async () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    run.logical_rule_id = null;
    run.rule_id = null;
    const st10 = run.steps.find((s: any) => s.stage_name === 'RULE_COMPILED');
    delete st10.step_metadata.rule_id;

    const wrapper = await createWrapper(run);
    await flushPromises();

    expect(wrapper.text()).not.toContain('RLE-SIG-1248');
    expect(wrapper.text()).not.toContain('RLE-001');
    expect(wrapper.text()).not.toContain('LR-WIN-PS-001');
    expect(wrapper.text()).toContain('NOT_RECORDED');
  });

  // 6. Real recorded zero values are preserved
  it('6. real recorded zero values are preserved', async () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    const st11 = run.steps.find((s: any) => s.stage_name === 'RULE_VALIDATED');
    st11.step_metadata = {
      pysigma_ast_status: 'PASS',
      schema_status: 'VALID',
      issues: [], // Genuinely recorded empty list of issues
    };

    const wrapper = await createWrapper(run);
    const stepper = wrapper.findComponent({ name: 'PipelineStepper' });
    await stepper.vm.$emit('select', { stageName: 'RULE_VALIDATED', stageOrder: 11, status: 'SUCCESS' });
    await flushPromises();

    expect(wrapper.text()).toContain('0 issues');
  });

  // 7. Rehearsal rejects incomplete or incorrectly ordered stages
  it('7. rehearsal rejects incomplete or incorrectly ordered stages', () => {
    const run = JSON.parse(JSON.stringify(baseRun));

    // Case A: 11 stages instead of 12
    const incompleteRun = JSON.parse(JSON.stringify(run));
    incompleteRun.steps.pop();
    expect(() => verifyCanonicalStages(incompleteRun, 'run-test-001')).toThrow(
      /expected 12 steps/i
    );

    // Case B: Incorrectly ordered stages
    const disorderedRun = JSON.parse(JSON.stringify(run));
    disorderedRun.steps[0].step_order = 2;
    expect(() => verifyCanonicalStages(disorderedRun, 'run-test-001')).toThrow(
      /expected step_order 1/i
    );
  });

  // 8. Rehearsal rejects a missing live validation record
  it('8. rehearsal rejects a missing live validation record', () => {
    const run = JSON.parse(JSON.stringify(baseRun));
    const st11 = run.steps.find((s: any) => s.stage_name === 'RULE_VALIDATED');
    st11.step_metadata = {}; // Missing pysigma_ast_status and schema_status

    expect(() => verifyCanonicalStages(run, 'run-test-001')).toThrow(
      /invalid pySigma .* or schema conformance/i
    );
  });

  // 9. Rehearsal rejects broken run-to-rule lineage
  it('9. rehearsal rejects broken run-to-rule lineage', () => {
    const run = JSON.parse(JSON.stringify(baseRun));

    // Case A: Stage 10 rule_id does not match live rule_id
    const brokenLineageRun = JSON.parse(JSON.stringify(run));
    const st10 = brokenLineageRun.steps.find((s: any) => s.stage_name === 'RULE_COMPILED');
    st10.step_metadata.rule_id = 'rule-mismatched-999';

    expect(() => verifyCanonicalStages(brokenLineageRun, 'run-test-001')).toThrow(
      /Stage 10 rule_id .* does not match liveRuleId/i
    );

    // Case B: live rule_id is null/missing
    const missingLiveRuleRun = JSON.parse(JSON.stringify(run));
    missingLiveRuleRun.rule_id = null;
    expect(() => verifyCanonicalStages(missingLiveRuleRun, 'run-test-001')).toThrow(
      /runData\.rule_id is missing/i
    );
  });
});
