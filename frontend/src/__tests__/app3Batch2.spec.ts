import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import RuleDetailView from '@/views/RuleDetailView.vue';
import EvaluationView from '@/views/EvaluationView.vue';
import ResearchTraceDetailView from '@/views/ResearchTraceDetailView.vue';
import ResearchTraceAblationView from '@/views/ResearchTraceAblationView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';
import TicketsView from '@/views/TicketsView.vue';

import { ruleService } from '@/services/ruleService';
import { replayService } from '@/services/replayService';
import { evaluationService } from '@/services/evaluationService';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { caseService } from '@/services/caseService';

import { useRulesStore } from '@/stores/rules';
import { useEvaluationWorkbenchStore } from '@/stores/evaluationWorkbench';
import { useResearchStore } from '@/stores/research';
import { useGenerationRunsStore } from '@/stores/generationRuns';
import { useCasesStore } from '@/stores/cases';
import { useTicketsStore } from '@/stores/tickets';

import type { RuleDetailResponse, ValidationRunResponse } from '@/types/rules';
import type { ReplayRunResponse } from '@/types/replay';
import type { EvaluationRunResponse } from '@/types/evaluation';
import type { ResearchIntegrationTrace, AblationComparison } from '@/types/research';
import type { GenerationRunResponse } from '@/types/generation';
import type { AuthoritativeCaseSummary, AuthoritativeCaseDetail } from '@/types/cases';
import type { TicketResponse, TicketListResponse } from '@/types/tickets';

// --- MOCK FIXTURES ---

const mockRuleDetailWithRun: RuleDetailResponse = {
  id: 'rule-uuid-001',
  logical_rule_id: 'LR-WIN-PS-001',
  version: 1,
  title: 'Suspicious Encoded PowerShell Execution',
  level: 'high',
  status: 'ACTIVE',
  artifact_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  authoritative_case_id: 'case_01_powershell_encoded',
  generation_run_id: 'gen-run-uuid-001',
  detection_specification_id: 'spec-uuid-001',
  sigma_yaml: 'title: Suspicious Encoded PowerShell Execution\nstatus: test',
  manifest: { compiler_version: '1.0.0', target_spec: 'sigma-hq-2.0' },
  artifact_path: 'rules/windows/process_creation/win_powershell_encoded.yml',
  validations: [],
  translations: [],
  created_at: '2026-11-05T12:00:03Z',
};

const mockValidationRun: ValidationRunResponse = {
  id: 'val-001',
  rule_id: 'rule-uuid-001',
  conformance_status: 'CONFORMANCE_VERIFIED',
  pysigma_valid: true,
  schema_valid: true,
  issues: [],
  evaluated_at: '2026-11-05T12:00:04Z',
};

const mockReplay: ReplayRunResponse = {
  id: 'rep-001',
  rule_id: 'rule-uuid-001',
  replay_status: 'PASS',
  telemetry_source: 'synthetic_powershell_evtx_bundle_v1.json',
  events_evaluated: 1000,
  match_count: 2,
  execution_error_count: 0,
  raw_matches: [],
  executed_at: '2026-11-06T00:10:00Z',
};

const mockTrace: ResearchIntegrationTrace = {
  trace_version: '1.0.0-research',
  generation_run_id: 'gen-run-uuid-001',
  ticket_id: 'TC-SEC-101',
  mode: 'LIVE_GENERATION',
  generation_architecture: 'KG_ASSISTED',
  generation_run_status: 'COMPLETED',
  created_at: '2026-11-06T08:00:00Z',
  st1: null as any,
  st2: null as any,
  retrieval: null as any,
  knowledge_graph: null as any,
  fusion: null as any,
  grounding: null as any,
  context: null as any,
  llm_draft: null as any,
  validation: null as any,
  sigma: {
    status: 'COMPILED',
    rule_id: 'rule-uuid-001',
  } as any,
  conformance: null as any,
  failure: null,
};

const mockAblationData: AblationComparison = {
  experiment_id: 'exp-ablation-001',
  ticket_id: 'TC-SEC-101',
  ticket_fingerprint: 'fp-101',
  provider_mode: 'MOCK_DETERMINISTIC',
  flat_run_id: 'run-flat-001',
  kg_run_id: 'run-kg-001',
  evidence_difference: {
    upstream_retrieval_identical: true,
    flat_item_count: 2,
    kg_item_count: 5,
    common_item_count: 2,
    kg_exclusive_item_count: 3,
    flat_exclusive_item_count: 0,
    structural_edge_count: 4,
    entity_expansion_count: 2,
  },
  flat_metrics: {
    retrieved_evidence_count: 2,
    unique_evidence_count: 2,
    fusion_supporting_evidence_count: 2,
    attack_technique_coverage: ['T1059.001'],
    kg_candidate_count: 0,
    kg_path_count: 0,
    context_evidence_count: 2,
    spec_verification_status: 'VERIFIED',
    sigma_conformance_status: 'CONFORMANCE_VERIFIED',
    generation_completed_status: 'COMPLETED',
  },
  kg_metrics: {
    retrieved_evidence_count: 5,
    unique_evidence_count: 5,
    fusion_supporting_evidence_count: 4,
    attack_technique_coverage: ['T1059.001', 'T1027'],
    kg_candidate_count: 4,
    kg_path_count: 3,
    context_evidence_count: 5,
    spec_verification_status: 'VERIFIED',
    sigma_conformance_status: 'CONFORMANCE_VERIFIED',
    generation_completed_status: 'COMPLETED',
  },
  scientific_claims_supported: ['KG traversal enriches auxiliary observables.'],
  scientific_claims_rejected: ['KG eliminates 100% of false positives.'],
  summary: 'Controlled ablation confirms KG expansion under matched inputs.',
};

describe('APP-3 Batch 2: Defense Navigation & Scientific Trace Integration', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.clearAllMocks();
  });

  // =========================================================================
  // TASK 1: RULE DETAIL TO EVALUATION NAVIGATION
  // =========================================================================
  describe('TASK 1 — RuleDetailView Navigation & Delineation', () => {
    it('provides direct Replay and Benchmark Evaluation navigation buttons', async () => {
      vi.spyOn(ruleService, 'get').mockResolvedValue(mockRuleDetailWithRun);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([mockValidationRun]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/rules/:ruleId', component: RuleDetailView },
          { path: '/evaluation', component: { template: '<div>Evaluation View</div>' } },
          { path: '/generation-runs/:runId', component: { template: '<div>Generation Run</div>' } },
          { path: '/research/trace/:runId', component: { template: '<div>Research Trace</div>' } },
        ],
      });

      router.push('/rules/rule-uuid-001');
      await router.isReady();

      const wrapper = mount(RuleDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Check Replay Telemetry button exists
      const replayBtn = wrapper.find('[aria-label="Replay Against Telemetry"]');
      expect(replayBtn.exists()).toBe(true);

      // Check Benchmark Evaluation button exists
      const evalBtn = wrapper.find('[aria-label="Benchmark Evaluation"]');
      expect(evalBtn.exists()).toBe(true);

      // Check Generation Run Cross-Link buttons exist
      const runBtn = wrapper.find('[aria-label="Inspect Generation Run"]');
      expect(runBtn.exists()).toBe(true);

      const traceBtn = wrapper.find('[aria-label="Audit Research Trace"]');
      expect(traceBtn.exists()).toBe(true);

      // Trigger Replay navigation
      await replayBtn.trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe('/evaluation');
      expect(router.currentRoute.value.query.rule_id).toBe('rule-uuid-001');
      expect(router.currentRoute.value.query.tab).toBe('replay');
    });

    it('clearly delineates AST conformance from downstream empirical detection', async () => {
      vi.spyOn(ruleService, 'get').mockResolvedValue(mockRuleDetailWithRun);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([mockValidationRun]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/rules/:ruleId', component: RuleDetailView }],
      });

      router.push('/rules/rule-uuid-001');
      await router.isReady();

      const wrapper = mount(RuleDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const text = wrapper.text();
      // Verifies presence of explanatory banner
      expect(text).toContain('Downstream Empirical Telemetry Verification');
      expect(text).toContain('Syntactic validation verifies pySigma AST conformance');
      expect(text).toContain('Downstream detection efficacy');
    });
  });

  // =========================================================================
  // TASK 2: EVALUATION VIEW QUERY BINDING & DEVELOPMENT EXPOSURE NOTICE
  // =========================================================================
  describe('TASK 2 — EvaluationView Query Binding & Governance', () => {
    it('supports both ?ruleId and ?rule_id and populates input without POST execution', async () => {
      const listReplaysSpy = vi.spyOn(replayService, 'listForRule').mockResolvedValue([mockReplay]);
      const createReplaySpy = vi.spyOn(replayService, 'create');
      const createEvalSpy = vi.spyOn(evaluationService, 'create');

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/evaluation', component: EvaluationView }],
      });

      // Navigate using camelCase ?ruleId=...
      router.push('/evaluation?ruleId=rule-target-xyz&tab=replay');
      await router.isReady();

      const wrapper = mount(EvaluationView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const input = wrapper.find<HTMLInputElement>('#rule-id-input');
      expect(input.element.value).toBe('rule-target-xyz');

      // History should have been requested (read-only GET)
      expect(listReplaysSpy).toHaveBeenCalledWith('rule-target-xyz');

      // CRITICAL INVARIANT: Replay execution (POST) must NOT have been called automatically
      expect(createReplaySpy).not.toHaveBeenCalled();
      expect(createEvalSpy).not.toHaveBeenCalled();
    });

    it('displays methodological integrity notice for development case exposure', async () => {
      vi.spyOn(replayService, 'listForRule').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/evaluation', component: EvaluationView }],
      });

      router.push('/evaluation?rule_id=rule-uuid-001&tab=evaluation');
      await router.isReady();

      const wrapper = mount(EvaluationView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const store = useEvaluationWorkbenchStore();
      // Set case hint to case_01
      store.caseIdHint = 'case_01_powershell_encoded';
      await flushPromises();

      const text = wrapper.text();
      expect(text).toContain('METHODOLOGICAL INTEGRITY NOTICE');
      expect(text).toContain('DEVELOPMENT CASE EXPOSURE (CASES 01–03)');
      expect(text).toContain('engineering verification rather than held-out causal detection generalization');
    });
  });

  // =========================================================================
  // TASK 3: RESEARCH TRACE DETAIL BREADCRUMBS & ACTION BUTTONS
  // =========================================================================
  describe('TASK 3 — ResearchTraceDetailView Integration', () => {
    it('renders breadcrumb trail and direct navigation action buttons', async () => {
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockTrace);
      vi.spyOn(generationService, 'get').mockResolvedValue({
        id: 'gen-run-uuid-001',
        ticket_business_id: 'TC-SEC-101',
      } as any);

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/research/trace/:runId', component: ResearchTraceDetailView },
          { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
          { path: '/generation-runs/:runId', component: { template: '<div>Run Detail</div>' } },
          { path: '/rules/:ruleId', component: { template: '<div>Rule Detail</div>' } },
          { path: '/research', component: { template: '<div>Research</div>' } },
          { path: '/tickets', component: { template: '<div>Tickets</div>' } },
        ],
      });

      router.push('/research/trace/gen-run-uuid-001');
      await router.isReady();

      const wrapper = mount(ResearchTraceDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Check breadcrumb
      const breadcrumb = wrapper.find('.breadcrumb-trail');
      expect(breadcrumb.exists()).toBe(true);
      expect(breadcrumb.text()).toContain('Generation Runs');
      expect(breadcrumb.text()).toContain('12-Stage Research Trace');

      // Check Back to Generation Run button
      const runBtn = wrapper.find('[aria-label="Back to Generation Run"]');
      expect(runBtn.exists()).toBe(true);

      // Check Inspect Rule button
      const ruleBtn = wrapper.find('[aria-label="Inspect Compiled Sigma Rule"]');
      expect(ruleBtn.exists()).toBe(true);

      // Check Compare with No-KG Ablation button
      const ablationBtn = wrapper.find('[aria-label="Compare with No-KG Ablation"]');
      expect(ablationBtn.exists()).toBe(true);

      // Click Compare with No-KG Ablation
      await ablationBtn.trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe('/research');
      expect(router.currentRoute.value.query.tab).toBe('ablation');
      expect(router.currentRoute.value.query.ticketId).toBe('TC-SEC-101');
    });

    it('B4-C: renders safe generic breadcrumb label and does not create broken link when runId is missing', async () => {
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockTrace);
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/research/trace/:runId?', component: ResearchTraceDetailView },
          { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
        ],
      });

      router.push('/research/trace/');
      await router.isReady();

      const wrapper = mount(ResearchTraceDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const breadcrumb = wrapper.find('.breadcrumb-trail');
      expect(breadcrumb.text()).toContain('Run (Unspecified)');
      expect(wrapper.find('[data-testid="trace-breadcrumb-run-link"]').exists()).toBe(false);

      const runBtn = wrapper.find('[aria-label="Back to Generation Run"]');
      await runBtn.trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe('/generation-runs');
    });
  });

  // =========================================================================
  // TASK 4: CONTROLLED ABLATION WORKBENCH INTEGRATION
  // =========================================================================
  describe('TASK 4 — ResearchTraceAblationView Integration', () => {
    it('supports ?ticketId and populates form without triggering execution', async () => {
      const runAblationSpy = vi.spyOn(ticketService, 'runAblation');

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/research', component: ResearchTraceAblationView }],
      });

      router.push('/research?tab=ablation&ticketId=TC-SEC-101');
      await router.isReady();

      const wrapper = mount(ResearchTraceAblationView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const input = wrapper.find<HTMLInputElement>('#ablation-ticket-id');
      expect(input.element.value).toBe('TC-SEC-101');

      // CRITICAL INVARIANT: must NOT automatically execute POST ablation on navigation
      expect(runAblationSpy).not.toHaveBeenCalled();

      // Shows empty state for ticket when no comparison has been executed yet
      expect(wrapper.text()).toContain('No ablation comparison recorded for ticket TC-SEC-101');

      // Shows methodology boundary banner
      expect(wrapper.text()).toContain('METHODOLOGICAL BOUNDARIES: A0 METHOD D vs A1 FLAT-RRF ABLATION');
    });
  });

  // =========================================================================
  // TASK 5: BATCH 1 FOLLOW-UP REFINEMENTS
  // =========================================================================
  describe('TASK 5 — Batch 1 Follow-up Refinements', () => {
    it('GenerationRunDetail: does not mark schema VALID without explicit metadata', async () => {
      const runWithoutSchemaMeta: GenerationRunResponse = {
        id: 'run-no-meta',
        ticket_id: 'TC-001',
        ticket_business_id: 'TKT-001',
        logical_rule_id: 'LR-001',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'f38dd00',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-05T12:00:00Z',
        completed_at: '2026-11-05T12:00:04Z',
        rule_yaml: 'title: Test Rule',
        steps: [
          {
            id: 'step-11',
            generation_run_id: 'run-no-meta',
            stage_name: 'RULE_VALIDATED',
            step_order: 11,
            status: 'SUCCESS',
            execution_mode: 'EXECUTED',
            duration_ms: 50,
            source_artifact_path: null,
            source_artifact_sha256: null,
            step_metadata: null, // NO schema_status or issues
            created_at: '2026-11-05T12:00:03Z',
          },
        ],
        evidence_snapshot: null,
        detection_specification: null,
      };

      vi.spyOn(generationService, 'get').mockResolvedValue(runWithoutSchemaMeta);
      vi.spyOn(generationService, 'listRuns').mockResolvedValue({
        items: [runWithoutSchemaMeta],
        total: 1,
        limit: 10,
        offset: 0,
      });

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/generation-runs/:runId', component: GenerationRunDetailView }],
      });

      router.push('/generation-runs/run-no-meta');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Switch to validation tab
      const valTab = wrapper.findAll('.preview-tab').find((b) => b.text().includes('Validation Summary'));
      expect(valTab?.exists()).toBe(true);
      await valTab!.trigger('click');
      await flushPromises();

      // Schema status must NOT be 'VALID' - must be 'NOT_EVALUATED'
      expect(wrapper.text()).toContain('NOT_EVALUATED');
      expect(wrapper.text()).not.toContain('Sigma Schema Conformance VALID');
    });

    it('AuthoritativeCases: shows guidance banner when case is not yet projected', async () => {
      const unprojectedCase = {
        case_id: 'case_unprojected_01',
        title: 'Unprojected Benchmark Fixture',
        ticket_id: 'TICKET-UNPROJECTED-001',
        research_checkpoint: 'f38dd00',
        logical_rule_id: 'LR-UNPROJ-01',
        severity: 'HIGH',
        threat_behavior: 'Some behavior',
        cti_sources: [],
        generation_architecture: 'KG_ASSISTED',
        generation_run_id: null, // NOT projected
        rule_id: null,
        replay_status: null,
        evaluation_status: null,
        known_scientific_limitations: [],
      } as AuthoritativeCaseDetail;

      const summaryCase = {
        case_id: 'case_unprojected_01',
        title: 'Unprojected Benchmark Fixture',
        ticket_id: 'TICKET-UNPROJECTED-001',
        logical_rule_id: 'LR-UNPROJ-01',
        severity: 'HIGH',
        research_checkpoint: 'f38dd00',
        generation_architecture: 'KG_ASSISTED',
        generation_run_id: null,
        rule_id: null,
        replay_status: null,
        evaluation_status: null,
        cti_sources: [],
      } as AuthoritativeCaseSummary;

      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([summaryCase]);
      vi.spyOn(caseService, 'getAuthoritative').mockResolvedValue(unprojectedCase);

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/cases', component: AuthoritativeCasesView }],
      });

      router.push('/cases');
      await router.isReady();

      const wrapper = mount(AuthoritativeCasesView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const banner = wrapper.find('.unprojected-guidance-banner');
      expect(banner.exists()).toBe(true);
      expect(banner.text()).toContain('CASE NOT YET PROJECTED INTO RUNTIME DATABASE');
      expect(banner.text()).toContain('Click Open Case first to materialize');
    });

    it('TicketsView: gracefully handles duplicate ticket ID without duplicate error crash', async () => {
      const existingTicket: TicketResponse = {
        id: 't-001',
        ticket_id: 'TICKET-LLM-001',
        title: 'Existing Demo Ticket',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'Process powershell.exe -enc execution',
        raw_hash: 'hash-001',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-05T09:00:00Z',
        updated_at: '2026-11-05T09:00:00Z',
      };

      vi.spyOn(ticketService, 'list').mockResolvedValue({
        items: [existingTicket],
        total: 1,
        limit: 10,
        offset: 0,
      });

      const selectTicketSpy = vi.spyOn(ticketService, 'get').mockResolvedValue(existingTicket);
      const createTicketSpy = vi.spyOn(ticketService, 'create');

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/tickets', component: TicketsView }],
      });

      router.push('/tickets');
      await router.isReady();

      const wrapper = mount(TicketsView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Fill embedded form with an existing ticket ID
      const idInput = wrapper.find<HTMLInputElement>('#embedded-ticket-id');
      expect(idInput.exists()).toBe(true);
      await idInput.setValue('TICKET-LLM-001');

      const titleInput = wrapper.find<HTMLInputElement>('#embedded-title');
      await titleInput.setValue('Duplicate test title');

      const sevSelect = wrapper.find<HTMLSelectElement>('#embedded-severity');
      await sevSelect.setValue('HIGH');

      const contentInput = wrapper.find<HTMLTextAreaElement>('#embedded-raw-content');
      await contentInput.setValue('Raw alert text for duplicate check');
      await flushPromises();

      // Submit form for already existing ticket
      const form = wrapper.find('.app3-form');
      expect(form.exists()).toBe(true);
      await form.trigger('submit');
      await flushPromises();

      // Must NOT make duplicate POST create call since item is already loaded
      expect(createTicketSpy).not.toHaveBeenCalled();

      // Selects the existing ticket instead
      const store = useTicketsStore();
      expect(store.selectedTicketId).toBe('TICKET-LLM-001');
    });
  });
});
