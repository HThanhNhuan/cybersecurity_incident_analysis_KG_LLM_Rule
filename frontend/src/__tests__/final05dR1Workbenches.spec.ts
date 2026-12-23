import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import RulesCatalogView from '@/views/RulesCatalogView.vue';
import EvaluationView from '@/views/EvaluationView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import DataTable from '@/components/common/DataTable.vue';

import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import { replayService } from '@/services/replayService';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import type { RuleDetailResponse, RuleSummaryResponse } from '@/types/rules';
import type { EvaluationRunResponse, EvaluationEventDetailResponse } from '@/types/evaluation';
import type { GenerationRunResponse, GenerationStepResponse } from '@/types/generation';

const RULE_003_ID = 'dba23720-bc8b-4679-bfb4-e5905f314087';
const RULE_C2_ID = '640bd46d-e4c3-539e-8534-b9b511db43e2';
const RULE_SCHTASKS_ID = '86978a21-bc70-5f69-9558-fb74db23993e';
const RULE_PS_ID = '6cb694b7-535c-5461-a920-b51bdeebd822';

const CATALOG_RULES: RuleSummaryResponse[] = [
  {
    id: RULE_003_ID,
    logical_rule_id: 'LR-TKT-FINAL04C-SMOKE-003',
    version: 1,
    title: 'PowerShell Hidden Window Execution',
    level: 'high',
    ticket_severity: 'HIGH',
    status: 'ACTIVE',
    artifact_sha256: '9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944',
    authoritative_case_id: null,
    generation_run_id: '4b388066-3ed8-4ed0-8f16-5f69cc3bb568',
    created_at: '2026-12-09T01:00:00Z',
    last_validation_status: 'CONFORMANCE_VERIFIED',
  },
  {
    id: RULE_C2_ID,
    logical_rule_id: 'LR-NET-C2-003',
    version: 1,
    title: 'Network C2 Beacon',
    level: 'high',
    ticket_severity: 'HIGH',
    status: 'ACTIVE',
    artifact_sha256: 'aaaa1111',
    authoritative_case_id: 'case_03_network_c2',
    generation_run_id: 'run-c2',
    created_at: '2026-11-01T00:00:00Z',
    last_validation_status: 'CONFORMANCE_VERIFIED',
  },
  {
    id: RULE_SCHTASKS_ID,
    logical_rule_id: 'LR-WIN-SCHTASKS-002',
    version: 1,
    title: 'Scheduled Task Persistence',
    level: 'medium',
    ticket_severity: 'MEDIUM',
    status: 'ACTIVE',
    artifact_sha256: 'bbbb2222',
    authoritative_case_id: 'case_02_schtasks',
    generation_run_id: 'run-schtasks',
    created_at: '2026-11-01T00:00:00Z',
    last_validation_status: 'CONFORMANCE_VERIFIED',
  },
  {
    id: RULE_PS_ID,
    logical_rule_id: 'LR-WIN-PS-001',
    version: 1,
    title: 'Encoded PowerShell Execution',
    level: 'high',
    ticket_severity: 'HIGH',
    status: 'ACTIVE',
    artifact_sha256: 'cccc3333',
    authoritative_case_id: 'case_01_powershell_encoded',
    generation_run_id: 'run-ps',
    created_at: '2026-11-01T00:00:00Z',
    last_validation_status: 'CONFORMANCE_VERIFIED',
  },
];

function makeRuleDetail(summary: RuleSummaryResponse, yamlLevel = 'high', yamlStatus = 'test'): RuleDetailResponse {
  return {
    ...summary,
    generation_run_id: summary.generation_run_id ?? null,
    detection_specification_id: `spec-${summary.logical_rule_id}`,
    sigma_yaml: `title: ${summary.title}\nid: 1df7adf8-87f0-54c9-80e0-b89a00013cb6\nstatus: ${yamlStatus}\nlevel: ${yamlLevel}\ndetection:\n  condition: selection\n`,
    manifest: { compiler: 'sigmagen-e2' },
    artifact_path: `rules/${summary.logical_rule_id}.yml`,
    validations: [],
    translations: [],
  };
}

const RUN_003_EVAL: EvaluationRunResponse = {
  id: 'b16c392e-b54a-4709-ba1e-cdbce02d89d9',
  rule_id: RULE_003_ID,
  evaluation_status: 'EVALUATED',
  ground_truth_status: 'AVAILABLE',
  benchmark_type: 'SYNTHETIC_APPLICATION_APPROVED',
  leakage_status: 'CLEAN',
  dataset_id: 'app_eval_smoke003_hidden_window_v1',
  dataset_version: '1.0.0',
  tp: 2,
  fp: 2,
  tn: 3,
  fn: 0,
  precision: 0.5,
  recall: 1.0,
  f1_score: 0.666667,
  false_positive_rate: 0.4,
  evaluated_at: '2026-12-09T02:10:00Z',
  evidence_card_json: {
    dataset_id: 'app_eval_smoke003_hidden_window_v1',
    dataset_version: '1.0.0',
    determinate_event_count: 7,
    total_fixture_events: 8,
    non_determinate_event_count: 1,
    evaluation_objective: 'Hidden Window PowerShell behavior detection',
    event_results: [
      {
        event_id: 'EV-01',
        category: 'target_behavior',
        ground_truth_label: 'POSITIVE',
        engine_status: 'MATCH',
        matched_predicates: ['Image', 'CommandLine'],
        classification: 'TP',
        determinate_eligible: true,
      },
      {
        event_id: 'EV-08',
        category: 'missing_field',
        ground_truth_label: 'UNKNOWN',
        engine_status: 'NO_MATCH',
        matched_predicates: [],
        classification: null,
        determinate_eligible: false,
      },
    ],
  },
};

describe('FINAL-05D-R1 Mounted Workbench Regression Tests', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('1. RulesCatalogView + real DataTable selection & scientific honesty', () => {
    it('clicks all 4 rule rows, distinguishes ticket HIGH vs YAML informational, and isolates detail/validation/evaluation', async () => {
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/rules', component: RulesCatalogView },
          { path: '/rules/:ruleId', component: { template: '<div />' } },
          { path: '/evaluation', component: { template: '<div />' } },
        ],
      });
      await router.push('/rules');
      await router.isReady();

      vi.spyOn(ruleService, 'list').mockResolvedValue({
        items: CATALOG_RULES,
        total: 4,
        limit: 20,
        offset: 0,
      });

      vi.spyOn(ruleService, 'get').mockImplementation(async (id: string) => {
        const found = CATALOG_RULES.find((r) => r.id === id)!;
        if (id === RULE_003_ID) return makeRuleDetail(found, 'informational', 'experimental');
        return makeRuleDetail(found, found.level, 'stable');
      });

      vi.spyOn(ruleService, 'getValidations').mockImplementation(async (id: string) => [
        {
          id: `val-${id.slice(0, 6)}`,
          rule_id: id,
          overall_status: 'CONFORMANCE_VERIFIED',
          pysigma_status: 'PASS',
          json_schema_status: 'PASS',
          validated_at: '2026-12-09T01:05:00Z',
        } as any,
      ]);

      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockImplementation(async (id: string) =>
        id === RULE_003_ID ? [RUN_003_EVAL] : []
      );
      vi.spyOn(ticketService, 'get').mockResolvedValue({ severity: 'HIGH' } as any);

      const wrapper = mount(RulesCatalogView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const dataTable = wrapper.findComponent(DataTable);
      expect(dataTable.exists()).toBe(true);
      const rows = dataTable.findAll('tbody tr');
      expect(rows.length).toBe(4);

      // Click each of the 4 rows and verify inspector updates to that exact rule
      for (let i = 0; i < CATALOG_RULES.length; i++) {
        await rows[i].trigger('click');
        await flushPromises();
        const expected = CATALOG_RULES[i];
        expect(dataTable.props('selectedRowKey')).toBe(expected.id);
        expect(wrapper.text()).toContain(expected.title);
        expect(wrapper.text()).toContain(expected.logical_rule_id);
        if (expected.id === RULE_003_ID) {
          expect(wrapper.text()).toContain('informational');
          expect(wrapper.text()).toContain('HIGH');
        }
      }
    });

    it('shows error state and does not fall back to another rule when detail fetch fails; guards rapid A->B race', async () => {
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/rules', component: RulesCatalogView }],
      });
      await router.push('/rules');
      await router.isReady();

      vi.spyOn(ruleService, 'list').mockResolvedValue({
        items: CATALOG_RULES,
        total: 4,
        limit: 20,
        offset: 0,
      });

      let resolveFirst!: (val: RuleDetailResponse) => void;
      const firstPromise = new Promise<RuleDetailResponse>((res) => {
        resolveFirst = res;
      });

      const getSpy = vi.spyOn(ruleService, 'get');
      getSpy.mockResolvedValueOnce(makeRuleDetail(CATALOG_RULES[0], 'informational', 'experimental'));
      getSpy.mockImplementationOnce(() => firstPromise); // slow A (index 1)
      getSpy.mockRejectedValueOnce(new Error('500 Detail Failed')); // fail B (index 2)

      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

      const wrapper = mount(RulesCatalogView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const rows = wrapper.findComponent(DataTable).findAll('tbody tr');
      // Rapid click row 1 (slow) then row 2 (fails)
      await rows[1].trigger('click');
      await rows[2].trigger('click');
      await flushPromises();

      // Resolve slow row 1 afterwards — must be ignored by monotonic request guard
      resolveFirst(makeRuleDetail(CATALOG_RULES[1], 'high', 'stable'));
      await flushPromises();

      expect(wrapper.text()).toContain('500 Detail Failed');
      expect(wrapper.text()).not.toContain('spec-LR-NET-C2-003');
    });
  });

  describe('2. EvaluationView canonical ruleId, parallel loading & Run 003 continuity', () => {
    it('normalizes ?rule_id= to canonical ?ruleId=, loads both histories, and renders Run 003 metrics + EV-08 inspector', async () => {
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/evaluation', component: EvaluationView },
          { path: '/rules/:ruleId', component: { template: '<div />' } },
          { path: '/generation-runs/:runId', component: { template: '<div />' } },
        ],
      });
      await router.push(`/evaluation?rule_id=${RULE_003_ID}&tab=evaluation`);
      await router.isReady();

      vi.spyOn(ruleService, 'get').mockResolvedValue(
        makeRuleDetail(CATALOG_RULES[0], 'informational', 'experimental')
      );
      vi.spyOn(replayService, 'listForRule').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([RUN_003_EVAL]);
      vi.spyOn(evaluationService, 'listDatasets').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'getEventDetail').mockResolvedValue({
        evaluation_id: RUN_003_EVAL.id,
        event_id: 'EV-08',
        ground_truth_label: 'UNKNOWN',
        ground_truth_rationale: 'Missing CommandLine field',
        engine_status: 'NO_MATCH',
        engine_reason: 'missing CommandLine',
        classification: null,
        missing_fields: ['CommandLine'],
        telemetry_fields: { Image: 'powershell.exe' },
      } as unknown as EvaluationEventDetailResponse);

      const wrapper = mount(EvaluationView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Canonical route query normalized to ruleId (no rule_id)
      expect(router.currentRoute.value.query.ruleId).toBe(RULE_003_ID);
      expect(router.currentRoute.value.query.rule_id).toBeUndefined();

      // Both histories loaded
      expect(replayService.listForRule).toHaveBeenCalledWith(RULE_003_ID);
      expect(evaluationService.listForRule).toHaveBeenCalledWith(RULE_003_ID);

      const text = wrapper.text();
      expect(text).toContain(RUN_003_EVAL.id);
      expect(text).toContain('app_eval_smoke003_hidden_window_v1@1.0.0');
      expect(text).toContain('0.5000');
      expect(text).toContain('1.0000');
      expect(text).toContain('0.6667');
      expect(text).toContain('0.4000');
      expect(text).toContain('7 / 8');
      expect(text).toContain('EV-08');
      expect(text).toContain('EXCLUDED (UNKNOWN)');

      // Inspect EV-08
      const inspectBtns = wrapper.findAll('button').filter((b) => b.text().trim() === 'Inspect');
      expect(inspectBtns.length).toBeGreaterThanOrEqual(2);
      await inspectBtns[1].trigger('click');
      await flushPromises();
      expect(wrapper.text()).toContain('Missing CommandLine field');
    });
  });

  describe('3. GenerationRunDetailView redesign & Run 001 / 002 / 003 isolation', () => {
    const makeStep = (runId: string, order: number, stage_name: string, status: string, duration_ms: number | null): GenerationStepResponse => ({
      id: `${runId}-step-${order}`,
      generation_run_id: runId,
      stage_name,
      step_order: order,
      status,
      execution_mode: 'ollama',
      duration_ms,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-12-09T01:00:00Z',
    });

    const RUN_001: GenerationRunResponse = {
      id: '073637e9-2101-4f85-9e0c-ca8957be994c',
      ticket_id: 'TKT-FINAL04C-SMOKE-001',
      mode: 'ollama',
      status: 'ABSTAINED',
      current_stage: 'CONTEXT_BUILT',
      research_checkpoint: 'FINAL-04C',
      authoritative_case_id: null,
      generation_architecture: 'task03j_e2_brgdg_v1',
      error_code: 'NO_SUPPORTED_CANDIDATE_MAPPING',
      safe_error_message: 'NO_SUPPORTED_CANDIDATE_MAPPING',
      started_at: '2026-12-08T10:00:00Z',
      completed_at: '2026-12-08T10:00:01Z',
      evidence_snapshot: null,
      detection_specification: null,
      steps: [
        makeStep('073637e9-2101-4f85-9e0c-ca8957be994c', 1, 'CREATED', 'SUCCESS', 10),
        makeStep('073637e9-2101-4f85-9e0c-ca8957be994c', 2, 'TICKET_INGESTED', 'SUCCESS', 15),
        makeStep('073637e9-2101-4f85-9e0c-ca8957be994c', 7, 'CONTEXT_BUILT', 'SKIPPED', 5),
      ],
    };

    const RUN_002: GenerationRunResponse = {
      id: '79dea520-7115-4e02-bf46-dd8107e354ed',
      ticket_id: 'TKT-FINAL04C-SMOKE-002',
      mode: 'ollama',
      status: 'FAILED',
      current_stage: 'SPEC_VERIFIED',
      research_checkpoint: 'FINAL-04C',
      authoritative_case_id: null,
      generation_architecture: 'task03j_e2_brgdg_v1',
      error_code: 'INVALID_MODEL_OBSERVATION_ID:REQ_02',
      safe_error_message: 'INVALID_MODEL_OBSERVATION_ID:REQ_02',
      started_at: '2026-12-08T11:00:00Z',
      completed_at: '2026-12-08T11:00:25Z',
      evidence_snapshot: null,
      detection_specification: null,
      steps: [
        makeStep('79dea520-7115-4e02-bf46-dd8107e354ed', 1, 'CREATED', 'SUCCESS', 10),
        makeStep('79dea520-7115-4e02-bf46-dd8107e354ed', 8, 'DRAFT_GENERATED', 'SUCCESS', 25000),
        makeStep('79dea520-7115-4e02-bf46-dd8107e354ed', 9, 'SPEC_VERIFIED', 'FAILED', 40),
      ],
    };

    const RUN_003: GenerationRunResponse = {
      id: '4b388066-3ed8-4ed0-8f16-5f69cc3bb568',
      ticket_id: 'TKT-FINAL04C-SMOKE-003',
      mode: 'ollama',
      status: 'COMPLETED',
      current_stage: 'RULE_READY',
      research_checkpoint: 'FINAL-04C-R4',
      authoritative_case_id: null,
      generation_architecture: 'task03j_e2_brgdg_v1',
      error_code: null,
      safe_error_message: null,
      rule_id: RULE_003_ID,
      started_at: '2026-12-09T01:00:00Z',
      completed_at: '2026-12-09T01:01:00Z',
      evidence_snapshot: null,
      detection_specification: null,
      steps: [
        makeStep('4b388066-3ed8-4ed0-8f16-5f69cc3bb568', 1, 'CREATED', 'SUCCESS', 10),
        makeStep('4b388066-3ed8-4ed0-8f16-5f69cc3bb568', 10, 'RULE_COMPILED', 'SUCCESS', 50),
        makeStep('4b388066-3ed8-4ed0-8f16-5f69cc3bb568', 11, 'RULE_VALIDATED', 'SUCCESS', 120),
        makeStep('4b388066-3ed8-4ed0-8f16-5f69cc3bb568', 12, 'RULE_READY', 'SUCCESS', 5),
      ],
    };

    it('renders Run 003 with CONFORMANCE_VERIFIED validation, all 4 tabs, and clears linked artifacts when switching to Run 001 and Run 002', async () => {
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/generation-runs', component: { template: '<div />' } },
          { path: '/generation-runs/:runId', component: GenerationRunDetailView },
          { path: '/workspace', component: { template: '<div />' } },
          { path: '/tickets', component: { template: '<div />' } },
          { path: '/rules/:ruleId', component: { template: '<div />' } },
          { path: '/evaluation', component: { template: '<div />' } },
          { path: '/research/trace/:runId', component: { template: '<div />' } },
        ],
      });
      await router.push(`/generation-runs/${RUN_003.id}`);
      await router.isReady();

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [RUN_003, RUN_002, RUN_001], total: 3, limit: 50, offset: 0 });
      vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => {
        if (id === RUN_003.id) return RUN_003;
        if (id === RUN_002.id) return RUN_002;
        return RUN_001;
      });
      vi.spyOn(generationService, 'getE2Investigation').mockImplementation(async (id: string) => ({
        run_id: id,
        provider_telemetry: { model: 'gpt-oss:20b', dispatch_count: id === RUN_001.id ? 0 : 1, response_count: id === RUN_001.id ? 0 : 1 },
      }) as any);
      vi.spyOn(ruleService, 'get').mockResolvedValue(makeRuleDetail(CATALOG_RULES[0], 'informational', 'experimental'));
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([
        {
          id: 'val-003',
          rule_id: RULE_003_ID,
          conformance_status: 'CONFORMANCE_VERIFIED',
          pysigma_valid: true,
          schema_valid: true,
          issues: [],
          evaluated_at: '2026-12-09T01:00:55Z',
        },
      ]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([RUN_003_EVAL]);

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Run 003 shows CONFORMANCE_VERIFIED (not NOT_EVALUATED) and 4 / 12 stages
      expect(wrapper.text()).toContain('4 / 12');
      expect(wrapper.text()).toContain('CONFORMANCE_VERIFIED');

      // Switch tabs: Stage Trace, Rule & Artifacts, Diagnostics
      await wrapper.find('#tab-stages').trigger('click');
      expect(wrapper.find('.stage-trace-split').exists()).toBe(true);
      await wrapper.find('#tab-artifacts').trigger('click');
      expect(wrapper.text()).toContain('LR-TKT-FINAL04C-SMOKE-003');
      await wrapper.find('#tab-diagnostics').trigger('click');
      expect(wrapper.text()).toContain('Open Full Research Trace');

      // Navigate to Run 001 (ABSTAINED) — must clear Run 003 rule & eval
      await router.push(`/generation-runs/${RUN_001.id}`);
      await flushPromises();
      expect(wrapper.text()).toContain('NO_SUPPORTED_CANDIDATE_MAPPING');
      expect(wrapper.text()).toContain('0 dispatches (preflight abstention');
      await wrapper.find('#tab-artifacts').trigger('click');
      expect(wrapper.text()).toContain('No Sigma Rule Generated');
      expect(wrapper.text()).not.toContain('LR-TKT-FINAL04C-SMOKE-003');

      // Navigate to Run 002 (FAILED) — must show INVALID_MODEL_OBSERVATION_ID:REQ_02
      await router.push(`/generation-runs/${RUN_002.id}`);
      await flushPromises();
      expect(wrapper.text()).toContain('INVALID_MODEL_OBSERVATION_ID:REQ_02');
    });
  });
});
