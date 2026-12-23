import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';

import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import TicketsView from '@/views/TicketsView.vue';
import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';

import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { caseService } from '@/services/caseService';

import { useGenerationRunsStore } from '@/stores/generationRuns';
import { useTicketsStore } from '@/stores/tickets';
import { useCasesStore } from '@/stores/cases';

import { ApiError } from '@/api/client';
import type { GenerationRunResponse } from '@/types/generation';
import type { TicketResponse, TicketListResponse } from '@/types/tickets';
import type { AuthoritativeCaseSummary, AuthoritativeCaseDetail } from '@/types/cases';

// Mock fixtures
const mockRunSuccess: GenerationRunResponse = {
  id: 'run-b1-001',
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
  rule_yaml: 'title: Suspicious Encoded PowerShell\nstatus: test\ndetection:\n  selection:\n    CommandLine|contains: -enc\n  condition: selection',
  steps: [
    {
      id: 'step-1',
      generation_run_id: 'run-b1-001',
      stage_name: 'CREATED',
      step_order: 1,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 15,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:00Z',
    },
    {
      id: 'step-8',
      generation_run_id: 'run-b1-001',
      stage_name: 'DRAFT_GENERATED',
      step_order: 8,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 1250,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        model_name: 'mock-llm-v1',
        llm_provider: 'ControlledDemoLLMProvider',
        prompt_tokens: 350,
        completion_tokens: 180,
      },
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-9',
      generation_run_id: 'run-b1-001',
      stage_name: 'SPEC_VERIFIED',
      step_order: 9,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 40,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        validation_status: 'VERIFIED',
        spec_hash: 'abc123hash',
      },
      created_at: '2026-11-05T12:00:02Z',
    },
    {
      id: 'step-11',
      generation_run_id: 'run-b1-001',
      stage_name: 'RULE_VALIDATED',
      step_order: 11,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 85,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: {
        conformance_status: 'CONFORMANCE_VERIFIED',
        parser_status: 'VALID',
        schema_status: 'VALID',
        warning_count: 2,
        error_count: 0,
        issues: ['Warning: Deprecated keyword "status: test"', 'Notice: Tag added'],
      },
      created_at: '2026-11-05T12:00:03Z',
    },
  ],
  evidence_snapshot: null,
  detection_specification: {
    id: 'spec-001',
    generation_run_id: 'run-b1-001',
    title: 'Suspicious Encoded PowerShell Specification',
    validation_status: 'VERIFIED',
    validated_confidence: 1.0,
    attack_techniques: [],
    log_source: { category: 'process_creation', product: 'windows' },
    selection_conditions: [],
    filters: [],
    condition: 'selection',
    spec_hash: 'spec-hash-123',
    generated_at: '2026-11-05T12:00:02Z',
  },
};

const mockTicket1: TicketResponse = {
  id: 't-uuid-001',
  ticket_id: 'TC-001',
  title: 'Suspicious PowerShell Execution via Encoded Command',
  severity: 'HIGH',
  status: 'ENRICHED',
  raw_content: 'Process powershell.exe executed with -EncodedCommand',
  raw_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  observables: [{ type: 'process', value: 'powershell.exe' }],
  quality_gate_result: { gate_name: 'ST-1', passed: true, confidence: 0.95 },
  created_at: '2026-11-05T09:00:00Z',
  updated_at: '2026-11-05T09:05:00Z',
};

const mockListResponse: TicketListResponse = {
  items: [mockTicket1],
  total: 1,
  limit: 10,
  offset: 0,
};

const mockCaseSummary: AuthoritativeCaseSummary = {
  case_id: 'case_01_powershell_encoded',
  ticket_id: 'TICKET-LLM-001',
  title: 'PowerShell Encoded Command Ingestion',
  severity: 'HIGH',
  logical_rule_id: 'LR-WIN-PS-001',
  research_checkpoint: 'f38dd00',
  generation_run_id: 'run-b1-001',
  rule_id: 'rule-001',
  generation_architecture: 'KG_ASSISTED',
  replay_status: 'LEAKAGE_FREE',
  evaluation_status: 'PASS',
  cti_sources: ['mitre_attack_v14'],
};

const mockCaseDetail: AuthoritativeCaseDetail = {
  ...mockCaseSummary,
  threat_behavior: 'Living-off-the-land obfuscated powershell execution',
  cti_sources: ['mitre_attack_v14'],
  generation_architecture: 'KG_ASSISTED',
  known_scientific_limitations: ['Historical development exposure'],
};

describe('APP-3 Batch 1 Acceptance Tests', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', redirect: '/tickets' },
        { path: '/tickets', component: TicketsView },
        { path: '/cases', component: AuthoritativeCasesView },
        { path: '/generation-runs/:runId', component: GenerationRunDetailView },
        { path: '/research/trace/:runId', component: { template: '<div>Research Trace Detail</div>' } },
        { path: '/rules/:ruleId', component: { template: '<div>Rule Detail</div>' } },
      ],
    });
  });

  describe('TASK 1 — GenerationRunDetailView', () => {
    it('1. switches tabs between Sigma Rule Preview, Validation Summary, and Execution Telemetry', async () => {
      vi.spyOn(generationService, 'get').mockResolvedValue(mockRunSuccess);

      await router.push('/generation-runs/run-b1-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Initially on 'preview' tab
      expect(wrapper.find('.rule-code-area').text()).toContain('title: Suspicious Encoded PowerShell');

      // Click 'Validation Summary'
      const tabs = wrapper.findAll('button.preview-tab');
      const valTab = tabs.find((t) => t.text().includes('Validation Summary'));
      expect(valTab).toBeDefined();
      await valTab?.trigger('click');
      await flushPromises();

      // Check validation summary pane rendered
      expect(wrapper.find('.validation-tab-pane').exists()).toBe(true);
      expect(wrapper.text()).toContain('pySigma AST Conformance');
      expect(wrapper.text()).toContain('Sigma Schema Conformance');
      expect(wrapper.text()).toContain('Warning: Deprecated keyword "status: test"');

      // Click 'Execution Telemetry'
      const teleTab = tabs.find((t) => t.text().includes('Execution Telemetry'));
      expect(teleTab).toBeDefined();
      await teleTab?.trigger('click');
      await flushPromises();

      // Check telemetry pane rendered
      expect(wrapper.find('.telemetry-tab-pane').exists()).toBe(true);
      expect(wrapper.text()).toContain('Wall-Clock Duration');
      expect(wrapper.text()).toContain('ControlledDemoLLMProvider');
      expect(wrapper.text()).toContain('350 in / 180 out');
    });

    it('2. removes misleading "Detection Eval (TP rate)" and shows dynamic issue count', async () => {
      vi.spyOn(generationService, 'get').mockResolvedValue(mockRunSuccess);

      await router.push('/generation-runs/run-b1-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Conflating "Detection Eval (TP rate)" must NOT appear
      expect(wrapper.text()).not.toContain('Detection Eval (TP rate)');

      // Shows pySigma AST Conformance
      expect(wrapper.text()).toContain('pySigma AST Conformance');

      // Dynamic warning count (2 warnings from fixture)
      expect(wrapper.text()).toContain('2 Issues');
    });

    it('3. displays pySigma NOT_EVALUATED when validation step is absent', async () => {
      const runWithoutVal: GenerationRunResponse = {
        ...mockRunSuccess,
        steps: [mockRunSuccess.steps[0]], // only CREATED step
      };
      vi.spyOn(generationService, 'get').mockResolvedValue(runWithoutVal);

      await router.push('/generation-runs/run-b1-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.text()).toContain('NOT_EVALUATED');
    });

    it('4. displays recorded step durations without hardcoded 204.0s or fabricated values', async () => {
      vi.spyOn(generationService, 'get').mockResolvedValue(mockRunSuccess);

      await router.push('/generation-runs/run-b1-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Hardcoded string "204.0s" must NOT appear
      expect(wrapper.text()).not.toContain('204.0s');
      expect(wrapper.text()).not.toContain('204000');
    });

    it('5. provides functional navigation to /research/trace/:runId', async () => {
      vi.spyOn(generationService, 'get').mockResolvedValue(mockRunSuccess);
      const pushSpy = vi.spyOn(router, 'push');

      await router.push('/generation-runs/run-b1-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const traceBtn = wrapper.find('button[aria-label="Audit 12-Stage Research Trace"]');
      expect(traceBtn.exists()).toBe(true);

      await traceBtn.trigger('click');
      expect(pushSpy).toHaveBeenCalledWith('/research/trace/run-b1-001');
    });
  });

  describe('TASK 2 — TicketsView', () => {
    it('1. removes hardcoded trend percentages from KPI metric cards', async () => {
      vi.spyOn(ticketService, 'list').mockResolvedValue(mockListResponse);
      vi.spyOn(ticketService, 'get').mockResolvedValue(mockTicket1);

      await router.push('/tickets');
      await router.isReady();

      const wrapper = mount(TicketsView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.text()).not.toContain('+17.3%');
      expect(wrapper.text()).not.toContain('+12.9%');
      expect(wrapper.text()).not.toContain('+28.7%');
      expect(wrapper.text()).not.toContain('+65.2%');
    });

    it('2. selects requested ticket from route query /tickets?ticketId=TC-001 and opens inspector', async () => {
      vi.spyOn(ticketService, 'list').mockResolvedValue(mockListResponse);
      const getSpy = vi.spyOn(ticketService, 'get').mockResolvedValue(mockTicket1);

      await router.push('/tickets?ticketId=TC-001');
      await router.isReady();

      const wrapper = mount(TicketsView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(getSpy).toHaveBeenCalledWith('TC-001');
      expect(wrapper.find('.inspector-panel').isVisible()).toBe(true);
      expect(wrapper.text()).toContain('Suspicious PowerShell Execution via Encoded Command');
    });

    it('3. displays clean Ticket Not Found error panel when ticketId query does not exist', async () => {
      vi.spyOn(ticketService, 'list').mockResolvedValue(mockListResponse);
      vi.spyOn(ticketService, 'get').mockRejectedValue(new ApiError(404, 'Ticket not found', 'TICKET_NOT_FOUND'));

      await router.push('/tickets?ticketId=TC-NONEXISTENT');
      await router.isReady();

      const wrapper = mount(TicketsView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('.not-found-wrap').exists()).toBe(true);
      expect(wrapper.text()).toContain('Ticket Not Found');
      expect(wrapper.text()).toContain('TC-NONEXISTENT');
    });
  });

  describe('TASK 3 — AuthoritativeCasesView Navigation', () => {
    it('1. provides "Open in Ticket Inspector" button navigating to /tickets?ticketId=<ticket_id>', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([mockCaseSummary]);
      vi.spyOn(caseService, 'getAuthoritative').mockResolvedValue(mockCaseDetail);
      const pushSpy = vi.spyOn(router, 'push');

      await router.push('/cases');
      await router.isReady();

      const wrapper = mount(AuthoritativeCasesView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const ticketInspectBtn = wrapper.find('button[aria-label="Open in Ticket Inspector"]');
      expect(ticketInspectBtn.exists()).toBe(true);

      await ticketInspectBtn.trigger('click');
      expect(pushSpy).toHaveBeenCalledWith('/tickets?ticketId=TICKET-LLM-001');
    });
  });
});
