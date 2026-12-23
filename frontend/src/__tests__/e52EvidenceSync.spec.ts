/**
 * e52EvidenceSync.spec.ts
 * Comprehensive E5-2 Regression Test Suite:
 * - P0-A: Generation run selector rendering multiple runs per ticket without collapsing
 * - P0-A: Truthful execution mode classification (FROZEN_DEMO, LIVE_GENERATION, UNKNOWN / NOT_RECORDED)
 * - P0-A: Explicit run selection, transition handling (Run A -> Run B -> Run A)
 * - P0-A: Stale asynchronous response protection (out-of-order resolution)
 * - P0-A: Pagination transparency (truncation notice when runsTotal > runs.length)
 * - P0-B: Run-scoped evidence synchronization & parent-child lineage verification
 * - P0-B / P0-03: Orphan snapshot detection ('ORPHAN — NO VALID PARENT RUN') and fail-closed content suppression
 * - P0-C / P0-02: Evidence source disclosure & AC-B08 Provider Lineage Safety (trace metadata does not elevate to provider)
 * - P0-D: Failed run handling (diagnostic banner, stage reporting, no synthetic Sigma rule)
 * - P0-D: Ground truth gating & metrics suppression for evaluation
 * - P0-04: Strict parent-child matching for validations, translations, and evaluations (missing/mismatched IDs excluded)
 * - P1-A: Target 11-tab navigation hierarchy, child nesting, and canonical routes
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import InvestigationSelector from '@/components/workspace/InvestigationSelector.vue';
import WorkspaceHeader from '@/components/workspace/WorkspaceHeader.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import AnalysisWorkspaceView from '@/views/AnalysisWorkspaceView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import Phase4Verification from '@/components/workspace/Phase4Verification.vue';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';

import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { useGenerationRunsStore } from '@/stores/generationRuns';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import { caseService } from '@/services/caseService';

import type { GenerationRunResponse } from '@/types/generation';
import type { TicketResponse } from '@/types/tickets';
import type { RuleDetailResponse, ValidationRunResponse, TranslationRunResponse } from '@/types/rules';

function makeRouter(initial = '/workspace') {
  const r = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', redirect: '/dashboard' },
      { path: '/dashboard', component: { template: '<div>Dashboard</div>' } },
      { path: '/tickets', component: { template: '<div>Tickets</div>' } },
      { path: '/workspace', component: AnalysisWorkspaceView },
      { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
      { path: '/generation-runs/:runId', component: GenerationRunDetailView },
      { path: '/rules', component: { template: '<div>Rules</div>' } },
      { path: '/rules/:ruleId', component: { template: '<div>RuleDetail</div>' } },
      { path: '/evaluation', component: { template: '<div>Evaluation</div>' } },
      { path: '/cases', component: { template: '<div>Cases</div>' } },
      { path: '/research', component: { template: '<div>Research</div>' } },
      { path: '/activity', component: { template: '<div>Activity</div>' } },
      { path: '/webhooks', component: { template: '<div>Webhooks</div>' } },
      { path: '/system', component: { template: '<div>System</div>' } },
    ],
  });
  r.push(initial);
  return r;
}

describe('E5-2: Navigation & Runtime Evidence Display Implementation', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  // =========================================================================
  // P0-A: Generation Run Selector & Async Race Protection
  // =========================================================================
  describe('P0-A: Generation Run Selector & Async Race Audit', () => {
    const mockRunsForTicket: GenerationRunResponse[] = [
      {
        id: '929c6443-8db6-5804-89a3-3ca218182632',
        ticket_id: '39357079-7e74-52d4-b5fb-20098196d2b8',
        ticket_business_id: 'TICKET-LLM-001',
        mode: 'FROZEN_DEMO',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'APP44D_FREEZE',
        authoritative_case_id: 'case_01_powershell_encoded',
        generation_architecture: 'FLAT_RETRIEVAL_NO_KG',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-15T10:00:00Z',
        completed_at: '2026-11-15T10:00:05Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      },
      {
        id: '03a3d526-7ee6-5387-a2f0-58d57d59bce2',
        ticket_id: '39357079-7e74-52d4-b5fb-20098196d2b8',
        ticket_business_id: 'TICKET-LLM-001',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T12:00:00Z',
        completed_at: '2026-11-16T12:00:10Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      },
      {
        id: '185a73e6-e3d6-5f56-ab38-f99ef0a41757',
        ticket_id: '39357079-7e74-52d4-b5fb-20098196d2b8',
        ticket_business_id: 'TICKET-LLM-001',
        mode: 'LIVE_GENERATION',
        status: 'FAILED',
        current_stage: 'SPEC_VERIFIED',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: 'DETECTION_SPEC_NOT_VERIFIED',
        safe_error_message: 'Stage 9 deterministic verification rejected draft.',
        started_at: '2026-11-16T14:00:00Z',
        completed_at: '2026-11-16T14:00:04Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      },
      {
        id: 'unrecorded-mode-run-001',
        ticket_id: '39357079-7e74-52d4-b5fb-20098196d2b8',
        ticket_business_id: 'TICKET-LLM-001',
        mode: '',
        status: 'RUNNING',
        current_stage: 'FUSION_COMPLETED',
        research_checkpoint: 'CHECKPOINT_3',
        authoritative_case_id: null,
        generation_architecture: null,
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T15:00:00Z',
        completed_at: null,
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      },
    ];

    it('renders all generation runs for a ticket without collapsing multiple runs', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(InvestigationSelector, {
        props: {
          runs: mockRunsForTicket,
          runsLoading: false,
          runsError: null,
          activeTicketBusinessId: 'TICKET-LLM-001',
        },
        global: { plugins: [router] },
      });

      const rows = wrapper.findAll('tbody tr');
      // All 4 runs must be preserved and rendered individually
      expect(rows).toHaveLength(4);

      // Verify each individual run ID is rendered
      expect(wrapper.find('[data-testid="run-id-929c6443-8db6-5804-89a3-3ca218182632"]').text()).toBe('929c6443-8db6-5804-89a3-3ca218182632');
      expect(wrapper.find('[data-testid="run-id-03a3d526-7ee6-5387-a2f0-58d57d59bce2"]').text()).toBe('03a3d526-7ee6-5387-a2f0-58d57d59bce2');
      expect(wrapper.find('[data-testid="run-id-185a73e6-e3d6-5f56-ab38-f99ef0a41757"]').text()).toBe('185a73e6-e3d6-5f56-ab38-f99ef0a41757');
      expect(wrapper.find('[data-testid="run-id-unrecorded-mode-run-001"]').text()).toBe('unrecorded-mode-run-001');
    });

    it('displays truthful execution mode badges (FROZEN_DEMO, LIVE_GENERATION, UNKNOWN / NOT_RECORDED)', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(InvestigationSelector, {
        props: {
          runs: mockRunsForTicket,
          runsLoading: false,
          runsError: null,
        },
        global: { plugins: [router] },
      });

      // FROZEN_DEMO
      const frozenPill = wrapper.find('[data-testid="run-mode-929c6443-8db6-5804-89a3-3ca218182632"]');
      expect(frozenPill.text()).toBe('FROZEN_DEMO');
      expect(frozenPill.classes()).toContain('mode-frozen');

      // LIVE_GENERATION
      const livePill = wrapper.find('[data-testid="run-mode-03a3d526-7ee6-5387-a2f0-58d57d59bce2"]');
      expect(livePill.text()).toBe('LIVE_GENERATION');
      expect(livePill.classes()).toContain('mode-live');

      // UNKNOWN / NOT_RECORDED (empty string mode)
      const unrecordedPill = wrapper.find('[data-testid="run-mode-unrecorded-mode-run-001"]');
      expect(unrecordedPill.text()).toBe('UNKNOWN / NOT_RECORDED');
      expect(unrecordedPill.classes()).toContain('mode-unrecorded');
    });

    it('supports explicit run selection emitting select-run event', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(InvestigationSelector, {
        props: {
          runs: mockRunsForTicket,
          runsLoading: false,
          runsError: null,
        },
        global: { plugins: [router] },
      });

      const selectBtn = wrapper.find('[data-testid="select-run-03a3d526-7ee6-5387-a2f0-58d57d59bce2"]');
      expect(selectBtn.exists()).toBe(true);
      await selectBtn.trigger('click');

      expect(wrapper.emitted('select-run')).toHaveLength(1);
      expect(wrapper.emitted('select-run')![0][0]).toEqual(mockRunsForTicket[1]);
    });

    it('displays truncation notice when runsTotal exceeds rendered runs length', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(InvestigationSelector, {
        props: {
          runs: mockRunsForTicket,
          runsLoading: false,
          runsError: null,
          runsTotal: 154, // total in DB exceeds loaded array
        },
        global: { plugins: [router] },
      });

      const notice = wrapper.find('[data-testid="runs-truncation-notice"]');
      expect(notice.exists()).toBe(true);
      expect(notice.text()).toContain('Showing 4 of 154 recorded runs');
    });

    it('protects against duplicate API loading during run selection transition', async () => {
      const getSpy = vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => {
        const found = mockRunsForTicket.find((r) => r.id === id);
        if (found) return found;
        throw new Error('Not found');
      });
      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: mockRunsForTicket, total: 4, limit: 100, offset: 0 });
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: '39357079-7e74-52d4-b5fb-20098196d2b8',
        ticket_id: 'TICKET-LLM-001',
        title: 'Powershell Execution',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-15T10:00:00Z',
        updated_at: '2026-11-15T10:00:00Z',
      });
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=' + mockRunsForTicket[0].id);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const initialGetCalls = getSpy.mock.calls.length;
      expect(initialGetCalls).toBe(1); // Loaded initial run once

      // Select Run 1 (03a3d526)
      const run1 = mockRunsForTicket[1];
      const selector = wrapper.findComponent(InvestigationSelector);
      selector.vm.$emit('select-run', run1);
      await flushPromises();

      // Only 1 additional call to generationService.get for run1 (no duplicate watcher call)
      expect(getSpy.mock.calls.length).toBe(initialGetCalls + 1);
      expect(getSpy.mock.calls[getSpy.mock.calls.length - 1][0]).toBe(run1.id);
    });

    it('protects against out-of-order stale Promise resolution during rapid transitions (Run A -> Run B)', async () => {
      let resolveRunA: (val: any) => void = () => {};
      let resolveRunB: (val: any) => void = () => {};

      const promiseRunA = new Promise((res) => { resolveRunA = res; });
      const promiseRunB = new Promise((res) => { resolveRunB = res; });

      vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => {
        if (id === mockRunsForTicket[0].id) return promiseRunA as any;
        if (id === mockRunsForTicket[1].id) return promiseRunB as any;
        throw new Error('Not found');
      });
      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: mockRunsForTicket, total: 4, limit: 100, offset: 0 });
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: '39357079-7e74-52d4-b5fb-20098196d2b8',
        ticket_id: 'TICKET-LLM-001',
        title: 'Powershell Execution',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-15T10:00:00Z',
        updated_at: '2026-11-15T10:00:00Z',
      });
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=' + mockRunsForTicket[0].id);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });

      // Rapidly switch to Run B before Run A finishes
      const selector = wrapper.findComponent(InvestigationSelector);
      selector.vm.$emit('select-run', mockRunsForTicket[1]);

      // Resolve Run B FIRST (current active sequence)
      resolveRunB(mockRunsForTicket[1]);
      await flushPromises();

      // Now resolve Run A LATE (out of order stale response)
      resolveRunA(mockRunsForTicket[0]);
      await flushPromises();

      // The active run MUST be Run B, NOT overwritten by late Run A!
      const header = wrapper.findComponent(WorkspaceHeader);
      expect(header.props('runId')).toBe(mockRunsForTicket[1].id);
    });
  });

  // =========================================================================
  // P0-C & P0-02: Evidence Source Disclosure & AC-B08 Provider Lineage Safety
  // =========================================================================
  describe('P0-C & P0-02: Evidence Source & AC-B08 Provider Lineage Safety', () => {
    it('discloses FROZEN RESEARCH BENCHMARK for frozen demo executions', () => {
      const wrapper = mount(WorkspaceHeader, {
        props: {
          executionMode: 'FROZEN_DEMO',
          status: 'COMPLETED',
          runId: '929c6443-8db6-5804-89a3-3ca218182632',
        },
        global: { plugins: [makeRouter()] },
      });

      const sourcePill = wrapper.find('[data-testid="ws-evidence-source-pill"]');
      expect(sourcePill.exists()).toBe(true);
      expect(sourcePill.text()).toBe('FROZEN RESEARCH BENCHMARK');
      expect(sourcePill.classes()).toContain('evidence-source-frozen');
    });

    it('discloses RECORDED RUNTIME EXECUTION for persisted runtime executions', () => {
      const wrapper = mount(WorkspaceHeader, {
        props: {
          executionMode: 'LIVE_GENERATION',
          status: 'COMPLETED',
          runId: '03a3d526-7ee6-5387-a2f0-58d57d59bce2',
        },
        global: { plugins: [makeRouter()] },
      });

      const sourcePill = wrapper.find('[data-testid="ws-evidence-source-pill"]');
      expect(sourcePill.exists()).toBe(true);
      expect(sourcePill.text()).toBe('RECORDED RUNTIME EXECUTION');
      expect(sourcePill.classes()).toContain('evidence-source-live');
    });

    it('discloses UNKNOWN / NOT_RECORDED when execution mode is absent or unrecorded', () => {
      const wrapper = mount(WorkspaceHeader, {
        props: {
          executionMode: null,
          status: 'RUNNING',
          runId: 'unrecorded-run',
        },
        global: { plugins: [makeRouter()] },
      });

      const sourcePill = wrapper.find('[data-testid="ws-evidence-source-pill"]');
      expect(sourcePill.exists()).toBe(true);
      expect(sourcePill.text()).toBe('UNKNOWN / NOT_RECORDED');
      expect(sourcePill.classes()).toContain('evidence-source-unrecorded');
    });

    it('P0-02 AC-B08 Safety: diagnostic trace metadata (llm_draft.model_identifier) does NOT elevate to verified provider, rendering NOT_RECORDED', async () => {
      const runWithoutStepProvider: GenerationRunResponse = {
        id: 'run-no-step-provider',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [
          {
            id: 'step-1',
            generation_run_id: 'run-no-step-provider',
            stage_name: 'DRAFT_GENERATED',
            step_order: 8,
            status: 'COMPLETED',
            execution_mode: 'DEMO',
            duration_ms: 100,
            source_artifact_path: null,
            source_artifact_sha256: null,
            step_metadata: {}, // Crucial: no provider_model in step metadata!
            created_at: '2026-11-16T10:00:02Z',
          },
        ],
        evidence_snapshot: null,
        detection_specification: null,
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [runWithoutStepProvider], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(runWithoutStepProvider);
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: 'ticket-1',
        ticket_id: 'TICKET-1',
        title: 'Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      });
      // Diagnostic trace contains llm_draft metadata
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({
        llm_draft: {
          model_identifier: 'unverified-external-gemini-2.0-flash',
          provider_class: 'MockProvider',
        },
      } as any);
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-no-step-provider');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Provider pill MUST remain NOT_RECORDED (AC-B08 safety), refusing to elevate trace metadata
      const providerPill = wrapper.find('[data-testid="ws-provider-pill"]');
      expect(providerPill.text()).toBe('NOT_RECORDED');
      expect(providerPill.classes()).toContain('provider-unrecorded');
    });
  });

  // =========================================================================
  // P0-B & P0-03: Lineage Synchronization & Orphan Fail-Closed Handling
  // =========================================================================
  describe('P0-B & P0-03: Lineage Synchronization & Orphan Handling', () => {
    it('detects ticket-run ownership mismatch and flags lineage as INVALID', async () => {
      const mismatchedRun: GenerationRunResponse = {
        id: 'run-mismatch-1',
        ticket_id: 'ticket-uuid-222',
        ticket_business_id: 'TICKET-B',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      };

      const conflictingTicket: TicketResponse = {
        id: 'ticket-uuid-111',
        ticket_id: 'TICKET-A',
        title: 'Conflicting Ticket Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'Raw report content',
        raw_hash: 'hash-a',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T09:00:00Z',
        updated_at: '2026-11-16T09:00:00Z',
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [mismatchedRun], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(mismatchedRun);
      vi.spyOn(ticketService, 'get').mockResolvedValue(conflictingTicket);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-mismatch-1');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const lineageAlert = wrapper.find('[data-testid="lineage-error-alert"]');
      expect(lineageAlert.exists()).toBe(true);
      expect(lineageAlert.text()).toContain('Lineage Contradiction: Ticket returned (TICKET-A) does not match run ticket reference');
    });

    it('P0-03 Fail-Closed: displays ORPHAN banner and SUPPRESSES untrusted evidence content when parent run mismatches', async () => {
      const orphanRun: GenerationRunResponse = {
        id: 'current-run-999',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: '790dffbb-5f27-4d8c-8174-5cecf6f912f1',
          generation_run_id: 'bcd77953-4e23-4163-a631-30ee77cff4fc', // Known orphan parent!
          bundle_id: 'BUNDLE-ORPHAN-001',
          summary_json: { untrusted_key: 'untrusted_value' },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      vi.spyOn(generationService, 'get').mockResolvedValue(orphanRun);
      const genStore = useGenerationRunsStore();
      genStore.currentRun = orphanRun;

      const router = makeRouter('/generation-runs/current-run-999');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const orphanAlert = wrapper.find('[data-testid="orphan-snapshot-alert"]');
      expect(orphanAlert.exists()).toBe(true);
      expect(orphanAlert.text()).toContain('ORPHAN — NO VALID PARENT RUN');
      expect(orphanAlert.text()).toContain('790dffbb-5f27-4d8c-8174-5cecf6f912f1');
      expect(orphanAlert.text()).toContain('bcd77953-4e23-4163-a631-30ee77cff4fc');
      expect(orphanAlert.text()).toContain('Untrusted snapshot content is suppressed');

      // Fail-closed verification: untrusted evidence summary must be SUPPRESSED
      expect(wrapper.find('[data-testid="trusted-evidence-summary"]').exists()).toBe(false);
      expect(wrapper.text()).not.toContain('untrusted_key');
    });

    it('renders trusted evidence summary when snapshot parent matches active run', async () => {
      const validRun: GenerationRunResponse = {
        id: 'legitimate-run-123',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: 'snapshot-valid-001',
          generation_run_id: 'legitimate-run-123', // Matches parent run
          bundle_id: 'BUNDLE-VALID-001',
          summary_json: { trusted_key: 'trusted_evidence' },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      vi.spyOn(generationService, 'get').mockResolvedValue(validRun);
      const genStore = useGenerationRunsStore();
      genStore.currentRun = validRun;

      const router = makeRouter('/generation-runs/legitimate-run-123');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // No orphan alert
      expect(wrapper.find('[data-testid="orphan-snapshot-alert"]').exists()).toBe(false);

      // Trusted summary is rendered
      expect(wrapper.find('[data-testid="trusted-evidence-summary"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="snapshot-parent-run-id"]').text()).toBe('legitimate-run-123');
      expect(wrapper.text()).toContain('BUNDLE-VALID-001');
    });
  });

  // =========================================================================
  // P0-D & P0-04: Failed Runs & Scientific Gating
  // =========================================================================
  describe('P0-D & P0-04: Failed Runs & Scientific Gating', () => {
    it('displays failed run diagnostic banner with failure stage and suppresses synthetic Sigma rules', async () => {
      const failedRun: GenerationRunResponse = {
        id: 'run-failed-stage9',
        ticket_id: 'ticket-uuid-001',
        ticket_business_id: 'TICKET-001',
        mode: 'LIVE_GENERATION',
        status: 'FAILED',
        current_stage: 'SPEC_VERIFIED',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: 'DETECTION_SPEC_NOT_VERIFIED',
        safe_error_message: 'Field whitelist check failed for target logsource.',
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:03Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      };

      const ticket: TicketResponse = {
        id: 'ticket-uuid-001',
        ticket_id: 'TICKET-001',
        title: 'Powershell Cradle',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'report',
        raw_hash: 'hash-001',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T09:00:00Z',
        updated_at: '2026-11-16T09:00:00Z',
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [failedRun], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(failedRun);
      vi.spyOn(ticketService, 'get').mockResolvedValue(ticket);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-failed-stage9&phase=4');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Failure banner check
      const failBanner = wrapper.find('[data-testid="run-failure-banner"]');
      expect(failBanner.exists()).toBe(true);
      expect(failBanner.text()).toContain('RUN EXECUTION FAILED');
      expect(failBanner.text()).toContain('SPEC_VERIFIED');
      expect(failBanner.text()).toContain('Field whitelist check failed for target logsource');

      // Phase 4 Sigma rule check: rule must NOT be synthesized
      const yamlBox = wrapper.find('[data-testid="p4-sigma-yaml"]');
      expect(yamlBox.text()).toContain('# No compiled Sigma YAML recorded for this rule');
    });

    it('suppresses classification metrics when ground truth is unavailable in Phase 5', () => {
      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'rule-1', logical_rule_id: 'LR-001' } as any,
          evaluations: [
            {
              id: 'eval-1',
              rule_id: 'rule-1',
              evaluation_status: 'PARTIALLY_EVALUATED',
              ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
              benchmark_type: 'TELEMETRY_REPLAY',
              leakage_status: 'NOT_CHECKED',
              tp: null,
              fp: null,
              tn: null,
              fn: null,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [makeRouter()] },
      });

      expect(wrapper.text()).toContain('GROUND TRUTH UNAVAILABLE');
      expect(wrapper.text()).toContain('Ground Truth Unavailable');
      expect(wrapper.text()).toContain('Classification Metrics Withheld');
      expect(wrapper.text()).toContain('NOT_EVALUATED');
    });

    it('P0-04 Evidence Integrity: excludes validations and translations with mismatched or missing rule_id', async () => {
      const runWithRule: GenerationRunResponse = {
        id: 'run-rule-test-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        rule_id: 'rule-target-123',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      };

      const ruleDetail: RuleDetailResponse = {
        id: 'rule-target-123',
        logical_rule_id: 'LR-001',
        version: 1,
        title: 'Rule Title',
        level: 'high',
        status: 'RULE_READY',
        artifact_sha256: 'sha-rule',
        authoritative_case_id: null,
        generation_run_id: 'run-rule-test-001',
        detection_specification_id: null,
        manifest: {},
        artifact_path: null,
        validations: [],
        translations: [],
        sigma_yaml: 'title: Rule',
        created_at: '2026-11-16T10:00:04Z',
      };

      const mockValidations: any[] = [
        { id: 'v-1', rule_id: 'rule-target-123', conformance_status: 'PASS', pysigma_valid: true, schema_valid: true, issues: [], evaluated_at: '2026-11-16T10:00:04Z' },
        { id: 'v-2', rule_id: 'rule-DIFFERENT-456', conformance_status: 'FAIL', pysigma_valid: false, schema_valid: false, issues: [], evaluated_at: '2026-11-16T10:00:04Z' }, // Mismatched rule_id
        { id: 'v-3', conformance_status: 'FAIL', pysigma_valid: false, schema_valid: false, issues: [], evaluated_at: '2026-11-16T10:00:04Z' }, // Missing rule_id
      ];

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [runWithRule], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(runWithRule);
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: 'ticket-1',
        ticket_id: 'TICKET-1',
        title: 'Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      });
      vi.spyOn(ruleService, 'get').mockResolvedValue(ruleDetail);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue(mockValidations);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-rule-test-001&phase=4');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Only the 1 matching validation record (v-1) must be passed to Phase 4
      const p4 = wrapper.findComponent(Phase4Verification);
      expect(p4.props('validations')).toHaveLength(1);
      expect((p4.props('validations') as any)[0].id).toBe('v-1');
    });
  });

  // =========================================================================
  // P1-A: Target 11-Tab Navigation Alignment
  // =========================================================================
  describe('P1-A: Target 11-Tab Navigation Alignment', () => {
    it('renders exact 3 navigation groups with canonical headings', () => {
      const wrapper = mount(AppSidebar, {
        props: { collapsed: false },
        global: { plugins: [makeRouter()] },
      });

      const headings = wrapper.findAll('.nav-group-heading').map((h) => h.text());
      expect(headings).toEqual([
        'Detection Workspace',
        'Research',
        'Systems',
      ]);
    });

    it('renders target 11 navigation items including ST (Security Ticket) and nests specialized views', () => {
      const wrapper = mount(AppSidebar, {
        props: { collapsed: false },
        global: { plugins: [makeRouter()] },
      });

      const links = wrapper.findAll('.nav-link');
      expect(links).toHaveLength(11);

      const labels = links.map((l) => l.text());
      expect(labels).toEqual([
        'Overview',
        'ST (Security Ticket)',
        'Analysis Workspace',
        'Generation Runs',
        'Detection Rules',
        'Evaluation',
        'Benchmark Library',
        'Research Experiment',
        'Activity & Notification',
        'Webhooks',
        'Settings & Setting Status',
      ]);

      // Verify child nesting classes on Generation Runs, Detection Rules, Evaluation
      const childLinks = wrapper.findAll('.nav-link.nav-child');
      expect(childLinks).toHaveLength(3);
      const childLabels = childLinks.map((l) => l.text());
      expect(childLabels).toEqual([
        'Generation Runs',
        'Detection Rules',
        'Evaluation',
      ]);
    });

    it('preserves all 11 canonical routes without inventing /status', () => {
      const router = makeRouter();
      const routes = router.getRoutes().map((r) => r.path);

      expect(routes).toContain('/dashboard');
      expect(routes).toContain('/tickets');
      expect(routes).toContain('/workspace');
      expect(routes).toContain('/generation-runs');
      expect(routes).toContain('/generation-runs/:runId');
      expect(routes).toContain('/rules');
      expect(routes).toContain('/rules/:ruleId');
      expect(routes).toContain('/evaluation');
      expect(routes).toContain('/cases');
      expect(routes).toContain('/research');
      expect(routes).toContain('/activity');
      expect(routes).toContain('/webhooks');
      expect(routes).toContain('/system');

      // Crucial: /status must NOT exist
      expect(routes).not.toContain('/status');
    });
  });

  // =========================================================================
  // P0-FailClosed: Provenance Edge Cases (Snapshot & Rule Missing/Mismatched Parent)
  // =========================================================================
  describe('P0-FailClosed: Provenance Edge Cases', () => {
    // 1. Snapshot parent matches — content displayed
    it('1. Snapshot parent matches — content displayed', async () => {
      const validRun: GenerationRunResponse = {
        id: 'run-snap-match-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: 'snap-match-001',
          generation_run_id: 'run-snap-match-001',
          bundle_id: 'BUNDLE-MATCH-001',
          summary_json: { verified_key: 'verified_val' },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      vi.spyOn(generationService, 'get').mockResolvedValue(validRun);
      const genStore = useGenerationRunsStore();
      genStore.currentRun = validRun;

      const router = makeRouter('/generation-runs/run-snap-match-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="orphan-snapshot-alert"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="unverified-snapshot-alert"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="trusted-evidence-summary"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('verified_val');
      expect(wrapper.find('[data-testid="snapshot-parent-run-id"]').text()).toBe('run-snap-match-001');
    });

    // 2. Snapshot parent mismatches — content suppressed
    it('2. Snapshot parent mismatches — content suppressed', async () => {
      const mismatchRun: GenerationRunResponse = {
        id: 'run-snap-mismatch-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: 'snap-mismatch-002',
          generation_run_id: 'run-completely-different',
          bundle_id: 'BUNDLE-MISMATCH-002',
          summary_json: { secret_data: 'suppressed_val' },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      vi.spyOn(generationService, 'get').mockResolvedValue(mismatchRun);
      const genStore = useGenerationRunsStore();
      genStore.currentRun = mismatchRun;

      const router = makeRouter('/generation-runs/run-snap-mismatch-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const alert = wrapper.find('[data-testid="orphan-snapshot-alert"]');
      expect(alert.exists()).toBe(true);
      expect(alert.text()).toContain('ORPHAN — NO VALID PARENT RUN');
      expect(wrapper.find('[data-testid="unverified-snapshot-alert"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="trusted-evidence-summary"]').exists()).toBe(false);
      expect(wrapper.text()).not.toContain('suppressed_val');
    });

    // 3. Snapshot parent missing/null/empty — content suppressed, explicit UNVERIFIED state
    it('3. Snapshot parent missing/null/empty — content suppressed, explicit UNVERIFIED state', async () => {
      const nullParentRun: GenerationRunResponse = {
        id: 'run-snap-null-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: 'snap-null-003',
          generation_run_id: null as any,
          bundle_id: 'BUNDLE-NULL-003',
          summary_json: { leaked_data: 'cannot_be_trusted' },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      vi.spyOn(generationService, 'get').mockResolvedValue(nullParentRun);
      const genStore = useGenerationRunsStore();
      genStore.currentRun = nullParentRun;

      const router = makeRouter('/generation-runs/run-snap-null-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const unverifiedAlert = wrapper.find('[data-testid="unverified-snapshot-alert"]');
      expect(unverifiedAlert.exists()).toBe(true);
      expect(unverifiedAlert.text()).toContain('UNVERIFIED — PARENT RUN NOT RECORDED');
      expect(wrapper.find('[data-testid="orphan-snapshot-alert"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="trusted-evidence-summary"]').exists()).toBe(false);
      expect(wrapper.text()).not.toContain('cannot_be_trusted');
    });

    // 4. Rule parent matches — trusted rule displayed
    it('4. Rule parent matches — trusted rule displayed in Analysis Workspace', async () => {
      const matchingRun: GenerationRunResponse = {
        id: 'run-rule-match-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        rule_id: 'rule-match-001',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      };

      const matchingRule: RuleDetailResponse = {
        id: 'rule-match-001',
        logical_rule_id: 'LR-MATCH-001',
        version: 1,
        title: 'Matching Trusted Rule',
        level: 'high',
        status: 'RULE_READY',
        artifact_sha256: 'sha-match',
        authoritative_case_id: null,
        generation_run_id: 'run-rule-match-001', // Matches active run
        detection_specification_id: null,
        manifest: {},
        artifact_path: null,
        validations: [],
        translations: [],
        sigma_yaml: 'title: Matching Trusted Rule',
        created_at: '2026-11-16T10:00:04Z',
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [matchingRun], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(matchingRun);
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: 'ticket-1',
        ticket_id: 'TICKET-1',
        title: 'Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      });
      vi.spyOn(ruleService, 'get').mockResolvedValue(matchingRule);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-rule-match-001&phase=4');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const p4 = wrapper.findComponent(Phase4Verification);
      expect(p4.props('rule')).not.toBeNull();
      expect(p4.props('rule')?.id).toBe('rule-match-001');
      expect(wrapper.find('[data-testid="rule-lineage-diagnostic"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="lineage-error-alert"]').exists()).toBe(false);

      const header = wrapper.findComponent(WorkspaceHeader);
      expect(header.props('lineageStatus')).toBe('VERIFIED');
    });

    // 5. Rule parent mismatches — lineage INVALID
    it('5. Rule parent mismatches — lineage INVALID and rule evidence suppressed', async () => {
      const mismatchRun: GenerationRunResponse = {
        id: 'run-rule-mismatch-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        rule_id: 'rule-mismatch-001',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      };

      const mismatchedRule: RuleDetailResponse = {
        id: 'rule-mismatch-001',
        logical_rule_id: 'LR-MISMATCH-001',
        version: 1,
        title: 'Mismatched Rule',
        level: 'high',
        status: 'RULE_READY',
        artifact_sha256: 'sha-mismatch',
        authoritative_case_id: null,
        generation_run_id: 'run-other-owner-888', // Different parent
        detection_specification_id: null,
        manifest: {},
        artifact_path: null,
        validations: [],
        translations: [],
        sigma_yaml: 'title: Mismatched Rule',
        created_at: '2026-11-16T10:00:04Z',
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [mismatchRun], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(mismatchRun);
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: 'ticket-1',
        ticket_id: 'TICKET-1',
        title: 'Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      });
      vi.spyOn(ruleService, 'get').mockResolvedValue(mismatchedRule);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-rule-mismatch-001&phase=4');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const alert = wrapper.find('[data-testid="lineage-error-alert"]');
      expect(alert.exists()).toBe(true);
      expect(alert.text()).toContain('Lineage Contradiction: Associated rule #rule-mis belongs to run #run-othe');

      const header = wrapper.findComponent(WorkspaceHeader);
      expect(header.props('lineageStatus')).toBe('INVALID');
    });

    // 6. Rule parent missing/null/empty — rule evidence suppressed, not VERIFIED, diagnostic shown
    it('6. Rule parent missing/null/empty — rule evidence suppressed, not VERIFIED, explicit diagnostic shown', async () => {
      const nullParentRun: GenerationRunResponse = {
        id: 'run-rule-nullparent-001',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        rule_id: 'rule-null-parent-001',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: null,
        detection_specification: null,
      };

      const ruleWithNullParent: RuleDetailResponse = {
        id: 'rule-null-parent-001',
        logical_rule_id: 'LR-NULL-001',
        version: 1,
        title: 'Unverified Rule',
        level: 'high',
        status: 'RULE_READY',
        artifact_sha256: 'sha-null',
        authoritative_case_id: null,
        generation_run_id: null as any, // Missing / null parent ID
        detection_specification_id: null,
        manifest: {},
        artifact_path: null,
        validations: [],
        translations: [],
        sigma_yaml: 'title: Unverified Rule',
        created_at: '2026-11-16T10:00:04Z',
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [nullParentRun], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(nullParentRun);
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: 'ticket-1',
        ticket_id: 'TICKET-1',
        title: 'Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      });
      vi.spyOn(ruleService, 'get').mockResolvedValue(ruleWithNullParent);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-rule-nullparent-001&phase=4');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Diagnostic banner is displayed
      const diag = wrapper.find('[data-testid="rule-lineage-diagnostic"]');
      expect(diag.exists()).toBe(true);
      expect(diag.text()).toContain('UNVERIFIED — PARENT RUN NOT RECORDED');
      expect(diag.text()).toContain('Associated rule #rule-nul has no recorded parent run identifier');

      // Crucial: not a contradiction / INVALID error
      expect(wrapper.find('[data-testid="lineage-error-alert"]').exists()).toBe(false);

      // Phase 4 rule prop is suppressed (null)
      const p4 = wrapper.findComponent(Phase4Verification);
      expect(p4.props('rule')).toBeNull();

      // Header lineage status is PARTIAL, not VERIFIED
      const header = wrapper.findComponent(WorkspaceHeader);
      expect(header.props('lineageStatus')).toBe('PARTIAL');
      expect(header.props('lineageStatus')).not.toBe('VERIFIED');
    });

    // 7. Switching from valid Run A to invalid Run B does not retain A's rule or snapshot
    it('7. Switching from valid Run A to invalid Run B does not retain As rule or snapshot', async () => {
      const runA: GenerationRunResponse = {
        id: 'run-valid-AAA',
        ticket_id: 'ticket-A',
        ticket_business_id: 'TICKET-A',
        rule_id: 'rule-AAA',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: 'snap-AAA',
          generation_run_id: 'run-valid-AAA',
          bundle_id: 'BUNDLE-AAA',
          summary_json: { node_count: 5 },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      const ruleA: RuleDetailResponse = {
        id: 'rule-AAA',
        logical_rule_id: 'LR-AAA',
        version: 1,
        title: 'Rule A',
        level: 'high',
        status: 'RULE_READY',
        artifact_sha256: 'sha-aaa',
        authoritative_case_id: null,
        generation_run_id: 'run-valid-AAA',
        detection_specification_id: null,
        manifest: {},
        artifact_path: null,
        validations: [],
        translations: [],
        sigma_yaml: 'title: Rule A',
        created_at: '2026-11-16T10:00:04Z',
      };

      const runB: GenerationRunResponse = {
        id: 'run-invalid-BBB',
        ticket_id: 'ticket-B',
        ticket_business_id: 'TICKET-B',
        rule_id: 'rule-BBB',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [],
        evidence_snapshot: {
          id: 'snap-BBB',
          generation_run_id: 'run-DIFFERENT-PARENT', // Mismatch!
          bundle_id: 'BUNDLE-BBB',
          summary_json: { node_count: 99 },
          created_at: '2026-11-16T10:00:01Z',
        },
        detection_specification: null,
      };

      const ticketA: TicketResponse = {
        id: 'ticket-A',
        ticket_id: 'TICKET-A',
        title: 'Ticket A',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content A',
        raw_hash: 'hash-a',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [runA, runB], total: 2, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => {
        if (id === 'run-valid-AAA') return runA;
        if (id === 'run-invalid-BBB') return runB;
        throw new Error('Not found');
      });
      vi.spyOn(ticketService, 'get').mockImplementation(async (id: string) => {
        if (id === 'ticket-A' || id === 'TICKET-A') return ticketA;
        throw new Error('Ticket B error');
      });
      vi.spyOn(ruleService, 'get').mockImplementation(async (id: string) => {
        if (id === 'rule-AAA') return ruleA;
        throw new Error('Rule B not loaded');
      });
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);
      vi.spyOn(generationService, 'getResearchTrace').mockRejectedValue(new Error('no trace'));
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-valid-AAA&phase=4');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Assert Run A is initially verified and active
      let p4 = wrapper.findComponent(Phase4Verification);
      expect(p4.props('rule')?.id).toBe('rule-AAA');

      // Now switch to Run B (invalid snapshot lineage)
      const selector = wrapper.findComponent(InvestigationSelector);
      selector.vm.$emit('select-run', runB);
      await flushPromises();

      // Run B triggers lineage contradiction error
      const errAlert = wrapper.find('[data-testid="lineage-error-alert"]');
      expect(errAlert.exists()).toBe(true);
      expect(errAlert.text()).toContain('Lineage Contradiction: Evidence snapshot #snap-BBB references parent run #run-DIFF');

      // Crucial: Run A's rule is NOT retained in Phase 4
      p4 = wrapper.findComponent(Phase4Verification);
      expect(p4.exists()).toBe(false); // phase canvas is replaced by lineage error alert
    });

    // 8. Existing orphan snapshot and AC-B08 regression behavior unchanged
    it('8. Existing orphan snapshot and AC-B08 regression behavior unchanged', async () => {
      const activeInvestigationStore = useActiveInvestigationStore();
      activeInvestigationStore.clearActive();

      // Run without step-level provider metadata
      const runUnresolvedProvider: GenerationRunResponse = {
        id: 'run-ac-b08-check',
        ticket_id: 'ticket-1',
        ticket_business_id: 'TICKET-1',
        mode: 'LIVE_GENERATION',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
        research_checkpoint: 'RUNTIME_EXEC',
        authoritative_case_id: null,
        generation_architecture: 'KG_ASSISTED',
        error_code: null,
        safe_error_message: null,
        started_at: '2026-11-16T10:00:00Z',
        completed_at: '2026-11-16T10:00:05Z',
        steps: [
          {
            id: 'step-1',
            generation_run_id: 'run-ac-b08-check',
            stage_name: 'DRAFT_GENERATED',
            step_order: 8,
            status: 'COMPLETED',
            execution_mode: 'DEMO',
            duration_ms: 100,
            source_artifact_path: null,
            source_artifact_sha256: null,
            step_metadata: {}, // No provider_model!
            created_at: '2026-11-16T10:00:02Z',
          },
        ],
        evidence_snapshot: null,
        detection_specification: null,
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [runUnresolvedProvider], total: 1, limit: 10, offset: 0 });
      vi.spyOn(generationService, 'get').mockResolvedValue(runUnresolvedProvider);
      vi.spyOn(ticketService, 'get').mockResolvedValue({
        id: 'ticket-1',
        ticket_id: 'TICKET-1',
        title: 'Title',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-16T10:00:00Z',
        updated_at: '2026-11-16T10:00:00Z',
      });
      // Even if research trace has diagnostic model identifier
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({
        llm_draft: {
          model_identifier: 'openai/gpt-4o',
          provider_class: 'OpenAIProvider',
        },
      } as any);
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=run-ac-b08-check');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const header = wrapper.findComponent(WorkspaceHeader);
      // Invariant: Trace metadata does not elevate to provider model
      expect(header.props('providerModel')).toBe('NOT_RECORDED');
    });
  });
});
