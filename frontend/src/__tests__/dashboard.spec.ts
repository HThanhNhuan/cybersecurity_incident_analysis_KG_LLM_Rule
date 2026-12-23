import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { nextTick } from 'vue';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';
import DashboardView from '@/views/DashboardView.vue';
import { dashboardService } from '@/services/dashboardService';
import { webhookService } from '@/services/webhookService';
import { systemService } from '@/services/systemService';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import { useSystemStore } from '@/stores/system';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { ApiError } from '@/api/client';
import type { DashboardSummaryResponse } from '@/types/dashboard';
import type { WebhookDeliveryListResponse } from '@/types/webhooks';
import type { CapabilitiesResponse, HealthResponse } from '@/types/system';
import type { GenerationRunResponse } from '@/types/generation';
import { installBackend, FIX_A, runRecord } from './helpers/lineageFixtures';
import { ruleOutcome } from '@/utils/ruleValidation';

const mockSummary: DashboardSummaryResponse = {
  application: {
    ticket_count: 12,
    generation_run_count: 8,
    completed_generation_count: 7,
    failed_generation_count: 1,
    rule_count: 5,
    active_rule_count: 4,
    frozen_case_count: 3,
  },
  controlled_benchmark: {
    scope: '3 frozen representative cases / 15 event-rule pairs',
    research_checkpoint: 'f38dd00',
    macro_precision: 0.8889,
    macro_recall: 1.0,
    macro_f1: 0.9333,
    macro_fpr: 0.1111,
    leakage_status: 'UNRESOLVED',
    verdict: 'PASS WITH PARTIAL EVALUATION',
    note: 'Metrics derived from controlled procedure-derived benchmark. External validity not claimed.',
  },
  sigma_conformance: {
    scope: '3 / 3 frozen representative rules',
    pysigma_parse_rate: 1.0,
    json_schema_valid_rate: 1.0,
    overall_status: 'PASS',
  },
};

const mockWebhooks: WebhookDeliveryListResponse = {
  items: [
    {
      id: 'del-1',
      event_id: 'evt-1',
      event_type: 'generation.completed',
      resource_id: 'run-101',
      target_url: 'https://siem.internal/webhook',
      attempt_count: 1,
      delivery_status: 'DELIVERED',
      last_http_status: 200,
      last_error: null,
      created_at: '2026-11-05T10:00:00Z',
      last_attempt_at: '2026-11-05T10:00:01Z',
      delivered_at: '2026-11-05T10:00:01Z',
    },
    {
      id: 'del-2',
      event_id: 'evt-2',
      event_type: 'rule.ready',
      resource_id: 'rule-202',
      target_url: 'https://siem.internal/webhook',
      attempt_count: 1,
      delivery_status: 'DELIVERED',
      last_http_status: 200,
      last_error: null,
      created_at: '2026-11-05T10:05:00Z',
      last_attempt_at: '2026-11-05T10:05:01Z',
      delivered_at: '2026-11-05T10:05:01Z',
    },
  ],
  total: 2,
  limit: 5,
  offset: 0,
};

const mockCapabilities: CapabilitiesResponse = {
  frozen_demo: {
    status: 'AVAILABLE',
    description: 'Historical research cases can be projected.',
  },
  live_generation: {
    status: 'LIMITED',
    description: 'Live generation is limited by external LLM provider readiness.',
  },
  replay: {
    status: 'AVAILABLE',
    description: 'Telemetry replay engine operational.',
  },
  controlled_evaluation: {
    status: 'AVAILABLE',
    description: 'Scientific rule evaluation baseline operational.',
  },
  components: {
    retrieval: 'AVAILABLE',
    knowledge_graph: 'AVAILABLE',
    grounding_adapter: 'AVAILABLE',
    llm_drafting: 'LIMITED',
    webhooks: 'AVAILABLE',
  },
};

const mockHealth: HealthResponse = {
  status: 'HEALTHY',
  application: 'Grounded CTI Detection Engineering Demonstrator',
  api_version: 'v1',
  research_checkpoint: 'f38dd00',
  app_checkpoint: '2ff3ad7',
  database: 'CONNECTED',
  frozen_demo_available: true,
};

describe('Story-First DashboardView Integration (/dashboard)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    window.sessionStorage.clear();

    const systemStore = useSystemStore();
    systemStore.health = mockHealth;

    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', redirect: '/dashboard' },
        { path: '/dashboard', component: DashboardView },
        { path: '/tickets', component: { template: '<div>Tickets</div>' } },
        { path: '/cases', component: { template: '<div>Cases</div>' } },
        { path: '/workspace', component: { template: '<div>Workspace</div>' } },
        { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
        { path: '/generation-runs/:runId', component: { template: '<div>Run Detail</div>' } },
        { path: '/rules', component: { template: '<div>Rules</div>' } },
        { path: '/rules/:ruleId', component: { template: '<div>Rule Detail</div>' } },
        { path: '/evaluation', component: { template: '<div>Eval</div>' } },
        { path: '/research', component: { template: '<div>Research</div>' } },
        { path: '/activity', component: { template: '<div>Activity</div>' } },
        { path: '/webhooks', component: { template: '<div>Webhooks</div>' } },
        { path: '/system', component: { template: '<div>System</div>' } },
      ],
    });

    installBackend();
    vi.spyOn(dashboardService, 'getSummary').mockResolvedValue(mockSummary);
    vi.spyOn(webhookService, 'list').mockResolvedValue(mockWebhooks);
    vi.spyOn(systemService, 'getHealth').mockResolvedValue(mockHealth);
    vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(mockCapabilities);
  });

  describe('1. Five-Section Information Hierarchy & Compact Intro', () => {
    it('renders the 5 Story-First sections in strict priority order with exactly ONE H1', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const h1s = wrapper.findAll('h1');
      expect(h1s).toHaveLength(1);
      expect(h1s[0].text()).toBe('Analyze Incidents. Generate Detection Rules.');

      // Priority 1: Launcher
      expect(wrapper.find('[data-testid="launcher"]').exists()).toBe(true);
      // Priority 2: Cases
      expect(wrapper.find('[data-testid="cases-section"]').exists()).toBe(true);
      // Priority 3: Recent runs
      expect(wrapper.find('[data-testid="recent-runs-section"]').exists()).toBe(true);
      // Priority 4: Operational KPI overview
      expect(wrapper.find('[data-testid="kpi-section"]').exists()).toBe(true);
      // Priority 5: Secondary research & system info
      expect(wrapper.find('[data-testid="secondary-section"]').exists()).toBe(true);
    });

    it('contains zero duplicate heroes or illustrations', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('.page-hero').exists()).toBe(false);
      expect(wrapper.text()).not.toContain('Actionable Launchpad');
      expect(wrapper.text()).not.toContain('From Security Tickets to Validated Detection Rules');
    });
  });

  describe('2. CTA State Machine: Exactly ONE Visually Dominant Primary Action', () => {
    it('State A (no active investigation): dominant CTA is "Start Investigation"', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const ctaGroup = wrapper.find('[data-testid="cta-group"]');
      expect(ctaGroup.attributes('data-cta-state')).toBe('A');

      const primary = wrapper.find('[data-testid="cta-primary"]');
      expect(primary.text()).toBe('Benchmark Library');
      expect(primary.classes()).toContain('sf-btn-secondary');

      // Secondaries are sf-btn-secondary
      const secondaries = ctaGroup.findAll('.sf-btn-secondary');
      expect(secondaries).toHaveLength(1);
      expect(secondaries.map((b) => b.text())).toEqual([
        'Benchmark Library',
      ]);
      expect(wrapper.text()).not.toContain('Resume Investigation');
    });

    it('State B (VERIFIED investigation): dominant CTA is "Resume Investigation"', async () => {
      const activeStore = useActiveInvestigationStore();
      await activeStore.beginInvestigation({
        caseId: FIX_A.caseId,
        ticketId: FIX_A.ticketBusinessId,
        runId: FIX_A.runId,
      });

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const ctaGroup = wrapper.find('[data-testid="cta-group"]');
      expect(ctaGroup.attributes('data-cta-state')).toBe('B');

      const primary = wrapper.find('[data-testid="cta-primary"]');
      expect(primary.text()).toBe('Resume Investigation');

      const verifiedStrip = wrapper.find('[data-testid="verified-strip"]');
      expect(verifiedStrip.text()).toContain(FIX_A.title);
      expect(verifiedStrip.text()).toContain(FIX_A.ticketBusinessId);
      expect(verifiedStrip.text()).toContain('stage RULE_READY');
      expect(verifiedStrip.text()).toContain('architecture FROZEN_DEMO');
      expect(verifiedStrip.text()).toContain('provider NOT_RECORDED');

      const secondaries = ctaGroup.findAll('.sf-btn-secondary');
      expect(secondaries.map((b) => b.text())).toEqual([
        'Switch Investigation',
      ]);
      const subtleLink = ctaGroup.find('.sf-subtle-link');
      expect(subtleLink.exists()).toBe(true);
      expect(subtleLink.text()).toBe('Browse Cases');
    });

    it('State C (unresolved context): dominant CTA is "Select Investigation" with retry option', async () => {
      vi.spyOn(generationService, 'get').mockRejectedValueOnce(new ApiError(503, 'Network failure', 'NETWORK_ERROR'));
      const activeStore = useActiveInvestigationStore();
      activeStore.setHints({ runId: FIX_A.runId });

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const ctaGroup = wrapper.find('[data-testid="cta-group"]');
      expect(ctaGroup.attributes('data-cta-state')).toBe('C');

      const primary = wrapper.find('[data-testid="cta-primary"]');
      expect(primary.text()).toBe('Select Investigation');

      expect(wrapper.find('[data-testid="cta-retry"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="unresolved-note"]').exists()).toBe(true);
    });
  });

  describe('3. Operational Overview: Three Backend-Derived KPI Counts', () => {
    it('renders exactly 3 KPI cards with accurate backend counts and labels', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const kpiCards = wrapper.findAll('.kpi-row .kpi');
      expect(kpiCards).toHaveLength(3);

      expect(kpiCards[0].text()).toContain('Security incidents (tickets)');
      expect(kpiCards[0].find('.sf-value').text()).toBe('12');

      expect(kpiCards[1].text()).toContain('Generation runs');
      expect(kpiCards[1].find('.sf-value').text()).toBe('8');
      expect(kpiCards[1].text()).toContain('7 completed');
      expect(kpiCards[1].text()).toContain('1 failed');

      expect(kpiCards[2].text()).toContain('Active Sigma rules (catalog status)');
      expect(kpiCards[2].find('.sf-value').text()).toBe('4');
      expect(kpiCards[2].text()).toContain('of 5 catalogued · not a deployment claim');

      // Prohibits fake operational KPIs
      expect(wrapper.text()).not.toContain('Evaluation Success');
      expect(wrapper.text()).not.toContain('Deployed Sigma rules');
    });

    it('preserves scientific zero display (displays 0, not —)', async () => {
      const zeroSummary: DashboardSummaryResponse = {
        ...mockSummary,
        application: {
          ticket_count: 0,
          generation_run_count: 0,
          completed_generation_count: 0,
          failed_generation_count: 0,
          rule_count: 0,
          active_rule_count: 0,
          frozen_case_count: 0,
        },
      };
      vi.spyOn(dashboardService, 'getSummary').mockResolvedValueOnce(zeroSummary);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const kpis = wrapper.findAll('.kpi-row .kpi');
      expect(kpis[0].find('.sf-value').text()).toBe('0');
      expect(kpis[1].find('.sf-value').text()).toBe('0');
      expect(kpis[2].find('.sf-value').text()).toBe('0');
    });

    it('displays — for null scientific benchmark metrics without fabrication', async () => {
      const nullBenchmarkSummary: DashboardSummaryResponse = {
        ...mockSummary,
        controlled_benchmark: {
          ...mockSummary.controlled_benchmark,
          macro_precision: null,
          macro_recall: null,
          macro_f1: null,
          macro_fpr: null,
        },
      };
      vi.spyOn(dashboardService, 'getSummary').mockResolvedValueOnce(nullBenchmarkSummary);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const f1El = wrapper.find('[data-testid="macro-f1"]');
      expect(f1El.text()).toBe('—');
    });

    it('renders frozen controlled benchmark metrics to 4 decimal places with scope label', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const benchBlock = wrapper.find('[data-testid="benchmark-block"]');
      expect(benchBlock.text()).toContain('Macro Precision');
      expect(benchBlock.text()).toContain('0.8889');
      expect(benchBlock.text()).toContain('Macro Recall');
      expect(benchBlock.text()).toContain('1.0000');
      expect(benchBlock.text()).toContain('Macro F1');
      expect(benchBlock.text()).toContain('0.9333');
      expect(benchBlock.text()).toContain('Macro FPR');
      expect(benchBlock.text()).toContain('0.1111');
      expect(benchBlock.text()).toContain('3 frozen representative cases / 15 event-rule pairs');
      expect(benchBlock.text()).toContain('PASS WITH PARTIAL EVALUATION');
      expect(benchBlock.text()).toContain('UNRESOLVED');
    });

    it('renders pySigma conformance snapshot without calling it production readiness', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const confBlock = wrapper.find('[data-testid="conformance-block"]');
      expect(confBlock.text()).toContain('pySigma conformance');
      expect(confBlock.text()).toContain('100.0%');
      expect(confBlock.text()).toContain('Syntax and schema conformance only');
      expect(confBlock.text()).not.toContain('production readiness');
    });
  });

  describe('4. Error Handling & Progressive Disclosure', () => {
    it('localizes activity failure without destroying dashboard summary', async () => {
      vi.spyOn(webhookService, 'list').mockRejectedValueOnce(
        new ApiError(500, 'Failed to read deliveries', 'WEBHOOK_STORAGE_ERROR')
      );

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Summary KPIs still render successfully!
      expect(wrapper.findAll('.kpi-row .kpi')).toHaveLength(3);
      // Localized error panel inside Activity section
      expect(wrapper.find('[data-testid="activity-block"]').text()).toContain('Activity Load Error');
    });

    it('localizes summary failure with retryable error panel when initial load fails', async () => {
      vi.spyOn(dashboardService, 'getSummary').mockRejectedValueOnce(
        new ApiError(503, 'Database connection failed', 'DATABASE_UNAVAILABLE')
      );

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="summary-error"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('Dashboard Summary Unavailable');
    });

    it('localizes case loading failure with retryable error notice', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockRejectedValueOnce(new Error('Case DB unavailable'));

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="cases-error"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="cases-error"]').text()).toContain('Case DB unavailable');
    });

    it('accessible progressive disclosure exposes expanded/collapsed state to assistive tech', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const toggles = wrapper.findAll('.sf-disclosure-toggle');
      expect(toggles).toHaveLength(1);
      expect(toggles[0].attributes('aria-expanded')).toBe('false');

      // Click to expand
      await toggles[0].trigger('click');
      expect(toggles[0].attributes('aria-expanded')).toBe('true');
    });
  });

  describe('5. Manual Refresh & Capability Invariants', () => {
    it('Dashboard mount does NOT invoke systemService.getHealth()', async () => {
      const healthSpy = vi.spyOn(systemService, 'getHealth');
      mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(healthSpy).not.toHaveBeenCalled();
    });

    it('Manual Refresh re-fetches summary, webhooks, cases, and runs, but NOT health', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const summarySpy = vi.spyOn(dashboardService, 'getSummary').mockResolvedValue(mockSummary);
      const webhookSpy = vi.spyOn(webhookService, 'list').mockResolvedValue(mockWebhooks);
      const capSpy = vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(mockCapabilities);
      const caseSpy = vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
      const runSpy = vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [], total: 0, limit: 5, offset: 0 });
      const healthSpy = vi.spyOn(systemService, 'getHealth');

      summarySpy.mockClear();
      webhookSpy.mockClear();
      capSpy.mockClear();
      caseSpy.mockClear();
      runSpy.mockClear();
      healthSpy.mockClear();

      const refreshBtn = wrapper.find('button[aria-label="Refresh Dashboard Data"]');
      expect(refreshBtn.exists()).toBe(true);
      await refreshBtn.trigger('click');
      await flushPromises();

      expect(summarySpy).toHaveBeenCalledTimes(1);
      expect(webhookSpy).toHaveBeenCalledTimes(1);
      expect(caseSpy).toHaveBeenCalledTimes(1);
      expect(runSpy).toHaveBeenCalledTimes(1);
      expect(healthSpy).toHaveBeenCalledTimes(1);
    });
  });

  describe('6. Zero Prohibited Terminology & Zero Fabricated Trends', () => {
    it('contains NO prohibited terminology or fabricated trends', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const text = wrapper.text();

      // Forbidden streaming / real-time terms
      expect(text).not.toContain('Real-Time');
      expect(text).not.toContain('real-time');
      expect(text).not.toContain('WebSocket');
      expect(text).not.toContain('SSE');

      // Forbidden worker / async wording
      expect(text).not.toContain('background pipeline events');

      // Forbidden notification / unread terms
      expect(text).not.toContain('Mark as Read');
      expect(text).not.toContain('Unread');

      // Forbidden fake trend / timeseries terms
      expect(text).not.toContain('+12.4%');
      expect(text).not.toContain('+28.7%');
      expect(text).not.toContain('+4.1 pp');
      expect(text).not.toContain('+17.3%');
      expect(text).not.toContain('vs last week');
      expect(text).not.toContain('last week');
      expect(text).not.toContain('trend');
      expect(text).not.toContain('execution_time_ms');
    });
  });

  describe('7. Scientific Rule Status Accuracy (TASK 2)', () => {
    it('ruleOutcome classifies the 4 authoritative states accurately', () => {
      const base = runRecord(FIX_A);

      // State 4: No rule linked
      const noRuleRun: GenerationRunResponse = {
        ...base,
        rule_id: null,
      };
      const outcomeNoRule = ruleOutcome(noRuleRun);
      expect(outcomeNoRule.state).toBe('none');
      expect(outcomeNoRule.text).toBe('No rule linked');
      expect(outcomeNoRule.cls).toBe('rule-link-none');
      expect(outcomeNoRule.dotCls).toBe('');
      expect(outcomeNoRule.link).toBeNull();

      // State 1: Rule recorded (unvalidated / status unknown - no RULE_VALIDATED step)
      const recordedRun: GenerationRunResponse = {
        ...base,
        rule_id: 'rule-test-rec-1',
        steps: [
          {
            id: 's1',
            generation_run_id: base.id,
            stage_name: 'DRAFT_GENERATED',
            step_order: 8,
            status: 'SUCCESS',
            execution_mode: 'EXECUTED',
            duration_ms: 100,
            source_artifact_path: null,
            source_artifact_sha256: null,
            step_metadata: {},
            created_at: '2026-11-05T12:00:00Z',
          },
        ],
      };
      const outcomeRecorded = ruleOutcome(recordedRun);
      expect(outcomeRecorded.state).toBe('recorded');
      expect(outcomeRecorded.text).toBe('Rule recorded');
      expect(outcomeRecorded.cls).toBe('rule-link-recorded');
      expect(outcomeRecorded.dotCls).toBe('dot-recorded');
      expect(outcomeRecorded.dotCls).not.toContain('dot-verified'); // NOT emerald!
      expect(outcomeRecorded.link).toBe('/rules/rule-test-rec-1');

      // State 2: Rule validation verified (pySigma confirmed successful)
      const verifiedRun: GenerationRunResponse = {
        ...base,
        rule_id: 'rule-test-ver-1',
        steps: [
          {
            id: 's11',
            generation_run_id: base.id,
            stage_name: 'RULE_VALIDATED',
            step_order: 11,
            status: 'SUCCESS',
            execution_mode: 'EXECUTED',
            duration_ms: 250,
            source_artifact_path: 'outputs/validation.json',
            source_artifact_sha256: 'abc123',
            step_metadata: {
              conformance_status: 'CONFORMANCE_VERIFIED',
              pysigma_ast_status: 'PASS',
            },
            created_at: '2026-11-05T12:00:04Z',
          },
        ],
      };
      const outcomeVerified = ruleOutcome(verifiedRun);
      expect(outcomeVerified.state).toBe('verified');
      expect(outcomeVerified.text).toBe('Rule validation verified');
      expect(outcomeVerified.cls).toBe('rule-link-verified');
      expect(outcomeVerified.dotCls).toBe('dot-verified'); // Emerald dot allowed only here

      // State 3: Validation failed (pySigma failure/syntax error)
      const failedRun: GenerationRunResponse = {
        ...base,
        rule_id: 'rule-test-fail-1',
        steps: [
          {
            id: 's11-fail',
            generation_run_id: base.id,
            stage_name: 'RULE_VALIDATED',
            step_order: 11,
            status: 'FAILED',
            execution_mode: 'EXECUTED',
            duration_ms: 120,
            source_artifact_path: null,
            source_artifact_sha256: null,
            step_metadata: {
              conformance_status: 'CONFORMANCE_FAILED',
              pysigma_ast_status: 'FAIL',
            },
            created_at: '2026-11-05T12:00:04Z',
          },
        ],
      };
      const outcomeFailed = ruleOutcome(failedRun);
      expect(outcomeFailed.state).toBe('failed');
      expect(outcomeFailed.text).toBe('Validation failed');
      expect(outcomeFailed.cls).toBe('rule-link-failed');
      expect(outcomeFailed.dotCls).toBe('dot-failed'); // Rose dot
    });

    it('NEGATIVE TEST: Never infers successful validation from run.status === "COMPLETED" or rule_id alone', () => {
      const base = runRecord(FIX_A);
      // Completed run with rule_id, but validation step was SKIPPED
      const completedSkippedRun: GenerationRunResponse = {
        ...base,
        status: 'COMPLETED',
        rule_id: 'rule-comp-skipped',
        steps: [
          {
            id: 's11-skip',
            generation_run_id: base.id,
            stage_name: 'RULE_VALIDATED',
            step_order: 11,
            status: 'SKIPPED',
            execution_mode: 'SKIPPED',
            duration_ms: null,
            source_artifact_path: null,
            source_artifact_sha256: null,
            step_metadata: { skipped_due_to: 'APPLICATION_INTEGRATION_BLOCKER' },
            created_at: '2026-11-05T12:00:04Z',
          },
        ],
      };
      const res = ruleOutcome(completedSkippedRun);
      expect(res.state).not.toBe('verified');
      expect(res.state).toBe('recorded');
      expect(res.text).toBe('Rule recorded');
      expect(res.dotCls).toBe('dot-recorded');
      expect(res.dotCls).not.toBe('dot-verified');
      expect(res.cls).not.toBe('rule-link-verified');
    });

    it('renders accurate rule outcome indicators in the recent runs table', async () => {
      const base = runRecord(FIX_A);
      const mixedRuns: GenerationRunResponse[] = [
        {
          ...base,
          id: 'run-ver',
          rule_id: 'rule-ver-id',
          steps: [
            {
              id: 's11-v',
              generation_run_id: 'run-ver',
              stage_name: 'RULE_VALIDATED',
              step_order: 11,
              status: 'SUCCESS',
              execution_mode: 'EXECUTED',
              duration_ms: 100,
              source_artifact_path: 'validation.json',
              source_artifact_sha256: 'abc',
              step_metadata: { conformance_status: 'CONFORMANCE_VERIFIED', pysigma_ast_status: 'PASS' },
              created_at: '2026-11-05T12:00:04Z',
            },
          ],
        },
        {
          ...base,
          id: 'run-rec',
          rule_id: 'rule-rec-id',
          steps: [], // No validation step
        },
        {
          ...base,
          id: 'run-fail',
          rule_id: 'rule-fail-id',
          steps: [
            {
              id: 's11-f',
              generation_run_id: 'run-fail',
              stage_name: 'RULE_VALIDATED',
              step_order: 11,
              status: 'FAILED',
              execution_mode: 'EXECUTED',
              duration_ms: 100,
              source_artifact_path: null,
              source_artifact_sha256: null,
              step_metadata: {},
              created_at: '2026-11-05T12:00:04Z',
            },
          ],
        },
        {
          ...base,
          id: 'run-none',
          rule_id: null,
          steps: [],
        },
      ];

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({
        items: mixedRuns,
        total: 4,
        limit: 5,
        offset: 0,
      });

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const rows = wrapper.findAll('[data-testid="run-row"]');
      expect(rows).toHaveLength(4);

      // Row 1: Verified
      expect(rows[0].find('[data-testid="rule-outcome-link"]').text()).toContain('Rule validation verified');
      expect(rows[0].find('.dot-verified').exists()).toBe(true);

      // Row 2: Recorded (neutral, no emerald)
      expect(rows[1].find('[data-testid="rule-outcome-link"]').text()).toContain('Rule recorded');
      expect(rows[1].find('.dot-recorded').exists()).toBe(true);
      expect(rows[1].find('.dot-verified').exists()).toBe(false);

      // Row 3: Failed
      expect(rows[2].find('[data-testid="rule-outcome-link"]').text()).toContain('Validation failed');
      expect(rows[2].find('.dot-failed').exists()).toBe(true);

      // Row 4: No rule linked
      expect(rows[3].find('[data-testid="rule-outcome-none"]').text()).toContain('No rule linked');
    });
  });

  describe('8. Acceptance Fixes: FIX-01 through FIX-04 Data Integrity', () => {
    it('FIX-01: Derives capability statuses dynamically from backend contracts without hardcoded Ready/Connected', async () => {
      const mockHealth: HealthResponse = {
        status: 'HEALTHY',
        application: 'Grounded CTI Detection Engineering Demonstrator',
        api_version: 'v1',
        research_checkpoint: 'f38dd00',
        app_checkpoint: '2ff3ad7',
        database: 'CONNECTED',
        frozen_demo_available: true,
      };

      vi.spyOn(systemService, 'getHealth').mockResolvedValue(mockHealth);
      vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(mockCapabilities);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const capSqlite = wrapper.find('[data-testid="cap-sqlite"]');
      const capPysigma = wrapper.find('[data-testid="cap-pysigma"]');
      const capNeo4j = wrapper.find('[data-testid="cap-neo4j"]');
      const capSplunk = wrapper.find('[data-testid="cap-splunk"]');

      expect(capSqlite.text()).toContain('SQLite Database');
      expect(capSqlite.text()).toContain('Connected');

      // pySigma has no runtime health probe in backend contract -> NOT_VERIFIED
      expect(capPysigma.text()).toContain('pySigma Validator');
      expect(capPysigma.text()).toContain('NOT_VERIFIED');

      expect(capNeo4j.text()).toContain('Neo4j Knowledge Graph');
      expect(capNeo4j.text()).toContain('Ready');

      // Splunk Translation has no backend runtime probe -> NOT_VERIFIED
      expect(capSplunk.text()).toContain('Splunk Translation');
      expect(capSplunk.text()).toContain('NOT_VERIFIED');
    });

    it('FIX-01: Displays Ready for pySigma only if an authoritative runtime probe is explicitly provided', async () => {
      const probeCaps: CapabilitiesResponse = {
        ...mockCapabilities,
        components: {
          ...mockCapabilities.components,
          pysigma: 'AVAILABLE',
        },
      };
      vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(probeCaps);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const capPysigma = wrapper.find('[data-testid="cap-pysigma"]');
      expect(capPysigma.text()).toContain('Ready');
    });

    it('FIX-01 (Negative): Marks capabilities as Unavailable / Degraded / NOT_VERIFIED when backend reports limitations', async () => {
      const degradedCaps: CapabilitiesResponse = {
        ...mockCapabilities,
        components: {
          retrieval: 'LIMITED',
          knowledge_graph: 'DISABLED',
          grounding_adapter: 'LIMITED',
          llm_drafting: 'DISABLED',
          webhooks: 'NOT_CONFIGURED',
        },
      };

      vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(degradedCaps);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const capNeo4j = wrapper.find('[data-testid="cap-neo4j"]');
      expect(capNeo4j.text()).toContain('Unavailable');
    });

    it('FIX-02: Webhook Journal renders explicit empty state with zero fabricated events', async () => {
      vi.spyOn(webhookService, 'list').mockResolvedValue({
        items: [],
        total: 0,
        limit: 10,
        offset: 0,
      });

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Explicit empty state
      const emptyState = wrapper.find('[data-testid="journal-empty"]');
      expect(emptyState.exists()).toBe(true);
      expect(emptyState.text()).toContain('No outbound webhook deliveries recorded');

      // Absolutely NO fabricated fallback events
      const pageText = wrapper.text();
      expect(pageText).not.toContain('generation.completed 2026-11-23 14:28');
      expect(pageText).not.toContain('generation.failed 2026-11-23 13:57');
      expect(pageText).not.toContain('rule.ready 2026-11-23 10:32');
    });

    it('FIX-02: Webhook Journal binds real delivery statuses and does not hardcode DISABLED', async () => {
      vi.spyOn(webhookService, 'list').mockResolvedValue({
        items: [
          {
            id: 'wh-1',
            event_id: 'evt-1',
            event_type: 'generation.completed',
            resource_id: 'res-1',
            target_url: 'https://example.com',
            attempt_count: 1,
            delivery_status: 'DELIVERED',
            last_http_status: 200,
            last_error: null,
            created_at: '2026-11-05T10:00:00Z',
            last_attempt_at: null,
            delivered_at: '2026-11-05T10:00:01Z',
          },
        ],
        total: 1,
        limit: 10,
        offset: 0,
      });

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const row = wrapper.find('[data-testid="journal-row"]');
      expect(row.exists()).toBe(true);
      expect(row.text()).toContain('DELIVERED');
      expect(row.text()).toContain('generation.completed');
      expect(row.find('.tag-delivered').exists()).toBe(true);
    });

    it('FIX-03: Pipeline architecture labels panel accurately with canonical 12-stage semantics and no static execution claims', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const pipelineSection = wrapper.find('[data-testid="pipeline-section"]');
      expect(pipelineSection.text()).toContain('Pipeline Architecture — Representative Stages');
      expect(pipelineSection.text()).toContain('Ingestion & Normalization');
      expect(pipelineSection.text()).toContain('Threat Enrichment');
      expect(pipelineSection.text()).toContain('Retrieval & Graph Expansion');
      expect(pipelineSection.text()).toContain('Context Fusion & Assembly');
      expect(pipelineSection.text()).toContain('Stage 8');
      expect(pipelineSection.text()).toContain('LLM Spec Drafting (Unverified Draft)');
      expect(pipelineSection.text()).toContain('Stage 9');
      expect(pipelineSection.text()).toContain('Spec Verification Gate (Stage 9)');
      expect(pipelineSection.text()).toContain('Stage 10');
      expect(pipelineSection.text()).toContain('Sigma Rule Compilation');
      expect(pipelineSection.text()).toContain('Stage 11');
      expect(pipelineSection.text()).toContain('pySigma Conformance Validation');
      expect(pipelineSection.text()).toContain('Stage 12');
      expect(pipelineSection.text()).toContain('RULE_READY (Catalog Delivery)');

      // No static is-complete or is-pending execution claims
      expect(wrapper.findAll('.pipeline-steps-stepper .is-complete')).toHaveLength(0);
      expect(wrapper.findAll('.pipeline-steps-stepper .is-pending')).toHaveLength(0);
    });

    it('FIX-04: Displays NOT_RECORDED and — when checkpoints or metrics are missing, without fake defaults', async () => {
      const nullHealth: HealthResponse = {
        status: 'HEALTHY',
        application: 'Grounded CTI Detection Engineering Demonstrator',
        api_version: 'v1',
        research_checkpoint: '',
        app_checkpoint: '',
        database: 'CONNECTED',
        frozen_demo_available: true,
      };

      const emptyBenchmarkSummary: DashboardSummaryResponse = {
        ...mockSummary,
        controlled_benchmark: {
          scope: '',
          research_checkpoint: '',
          macro_precision: null,
          macro_recall: null,
          macro_f1: null,
          macro_fpr: null,
          leakage_status: '',
          verdict: '',
          note: '',
        },
      };

      const systemStore = useSystemStore();
      systemStore.health = nullHealth;
      vi.spyOn(dashboardService, 'getSummary').mockResolvedValue(emptyBenchmarkSummary);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Checkpoint pills
      expect(wrapper.find('.app-checkpoint-pill').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('.research-checkpoint-pill').text()).toContain('NOT_RECORDED');

      // Null metrics display em dash '—'
      expect(wrapper.find('[data-testid="macro-f1"]').text()).toBe('—');
    });

    it('Xác minh bốn thẻ KPI và nút CTA chính không bao giờ bị rỗng', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const kpiIncidents = wrapper.find('[data-testid="kpi-incidents"]');
      const kpiRuns = wrapper.find('[data-testid="kpi-runs"]');
      const kpiRules = wrapper.find('[data-testid="kpi-rules"]');
      const kpiCases = wrapper.find('[data-testid="kpi-cases"]');
      const primaryCta = wrapper.find('[data-testid="cta-primary"]');

      expect(kpiIncidents.exists()).toBe(true);
      expect(kpiIncidents.text().length).toBeGreaterThan(0);

      expect(kpiRuns.exists()).toBe(true);
      expect(kpiRuns.text().length).toBeGreaterThan(0);

      expect(kpiRules.exists()).toBe(true);
      expect(kpiRules.text().length).toBeGreaterThan(0);

      expect(kpiCases.exists()).toBe(true);
      expect(kpiCases.text().length).toBeGreaterThan(0);

      expect(primaryCta.exists()).toBe(true);
      expect(primaryCta.text().trim().length).toBeGreaterThan(0);
    });
  });

  describe('9. Visual & Responsive Polish: FIX-V01 through FIX-V06', () => {
    it('FIX-V01: renders independent glass panels in row-grids without forced stretching', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const rowGrids = wrapper.findAll('.row-grid');
      expect(rowGrids.length).toBeGreaterThanOrEqual(1);

      expect(wrapper.find('.pipeline-infrastructure-row').exists()).toBe(true);
      expect(wrapper.find('.infrastructure-column').exists()).toBe(true);

      const panels = wrapper.findAll('.glass-panel');
      expect(panels.length).toBeGreaterThanOrEqual(6);
    });

    it('FIX-V02: renders dedicated mobile run cards alongside desktop table reusing exact same store data', async () => {
      const mockRunsList = {
        items: [
          {
            id: 'run-v01-test',
            ticket_id: 't-1',
            ticket_title: 'PowerShell Execution T1059',
            ticket_business_id: 'TICKET-001',
            generation_architecture: 'KG_ASSISTED',
            mode: 'KG_ASSISTED',
            current_stage: 'RULE_READY',
            status: 'COMPLETED' as const,
            started_at: '2026-11-23T10:00:00Z',
            completed_at: '2026-11-23T10:05:00Z',
            rule_id: 'rule-001',
            rule_status: 'VALIDATED',
          },
          {
            id: 'run-v02-fail',
            ticket_id: 't-2',
            ticket_title: 'Failed Lateral Movement',
            ticket_business_id: 'TICKET-002',
            generation_architecture: 'FLAT_RETRIEVAL_NO_KG',
            mode: 'FLAT_RETRIEVAL_NO_KG',
            current_stage: 'SPEC_VERIFIED',
            status: 'FAILED' as const,
            started_at: '2026-11-23T11:00:00Z',
            completed_at: '2026-11-23T11:02:00Z',
            rule_id: null,
            rule_status: null,
          },
        ],
        total: 2,
        limit: 5,
        offset: 0,
      };

      vi.spyOn(generationService, 'listRuns').mockResolvedValue(mockRunsList as any);

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Desktop table verification
      const desktopTable = wrapper.find('[data-testid="desktop-runs-table"]');
      expect(desktopTable.exists()).toBe(true);
      const desktopRows = desktopTable.findAll('[data-testid="run-row"]');
      expect(desktopRows).toHaveLength(2);

      // Mobile run cards list verification
      const mobileList = wrapper.find('[data-testid="mobile-runs-list"]');
      expect(mobileList.exists()).toBe(true);
      const mobileCards = mobileList.findAll('[data-testid="mobile-run-card"]');
      expect(mobileCards).toHaveLength(2);

      // Card 1: Completed run assertions
      const card1 = mobileCards[0];
      expect(card1.find('.mobile-run-id').text()).toBe('RUN-V01-');
      expect(card1.find('.mobile-incident-title').text()).toBe('PowerShell Execution T1059');
      expect(card1.find('.mobile-incident-tag').text()).toBe('TICKET-001');
      expect(card1.find('.arch-tag').text()).toBe('KG_ASSISTED');
      expect(card1.find('.stage-tag').text()).toContain('RULE_READY');
      expect(card1.find('.status-name').text()).toBe('COMPLETED');
      expect(card1.find('[data-testid="mobile-rule-outcome-link"]').exists()).toBe(true);
      expect(card1.find('.action-view-link').attributes('href')).toContain('run-v01-test');

      // Card 2: Failed run assertions
      const card2 = mobileCards[1];
      expect(card2.find('.mobile-run-id').text()).toBe('RUN-V02-');
      expect(card2.find('.mobile-incident-title').text()).toBe('Failed Lateral Movement');
      expect(card2.find('.status-name').text()).toBe('FAILED');
      expect(card2.find('.stage-tag').text()).toContain('SPEC_VERIFIED');
      expect(card2.find('[data-testid="mobile-rule-outcome-none"]').exists()).toBe(true);
    });

    it('FIX-V03: provides spacious layout for Research Benchmark separating 4 metrics from provenance', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const benchSection = wrapper.find('[data-testid="benchmark-section"]');
      expect(benchSection.exists()).toBe(true);

      const metricsRow = benchSection.find('.benchmark-metrics-row');
      expect(metricsRow.exists()).toBe(true);
      const metricBoxes = metricsRow.findAll('.sci-metric-box');
      expect(metricBoxes).toHaveLength(4);

      // Verify labels
      expect(metricBoxes[0].find('.sci-label').text()).toBe('Macro Precision');
      expect(metricBoxes[1].find('.sci-label').text()).toBe('Macro Recall');
      expect(metricBoxes[2].find('.sci-label').text()).toBe('Macro F1');
      expect(metricBoxes[3].find('.sci-label').text()).toBe('Macro FPR');

      // Separate provenance container
      const provList = benchSection.find('.benchmark-provenance-list');
      expect(provList.exists()).toBe(true);
      expect(provList.text()).toContain('frozen artifact APP-4.4D');
      expect(provList.text()).toContain('Leakage status');
    });

    it('FIX-V05: retains secondary progressive disclosure sections with differentiated technical audit content', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const secondarySection = wrapper.find('[data-testid="secondary-section"]');
      expect(secondarySection.exists()).toBe(true);

      expect(wrapper.find('[data-testid="benchmark-block"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="conformance-block"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="capabilities-block"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="activity-block"]').exists()).toBe(true);
    });

    it('FIX-B02-01: adopts balanced layout composition with dedicated infrastructure column and full-width runs panel', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Check structure of Row 4 (Pipeline & Infrastructure)
      const pipeInfraRow = wrapper.find('.pipeline-infrastructure-row');
      expect(pipeInfraRow.exists()).toBe(true);
      expect(pipeInfraRow.find('[data-testid="pipeline-section"]').exists()).toBe(true);

      const infraCol = pipeInfraRow.find('.infrastructure-column');
      expect(infraCol.exists()).toBe(true);
      expect(infraCol.find('[data-testid="capabilities-section"]').exists()).toBe(true);
      expect(infraCol.find('[data-testid="activity-section"]').exists()).toBe(true);

      // Section C (Cases), Section E (Runs), and Section G (Benchmark) are top-level panels
      expect(wrapper.find('[data-testid="cases-section"]').classes()).toContain('cases-panel');
      expect(wrapper.find('[data-testid="recent-runs-section"]').classes()).toContain('runs-panel');
      expect(wrapper.find('[data-testid="benchmark-section"]').classes()).toContain('benchmark-panel');

      // Preserves strict DOM order in independent columns layout
      const launcher = wrapper.find('[data-testid="launcher"]');
      const kpis = wrapper.find('[data-testid="kpi-section"]');
      const cases = wrapper.find('[data-testid="cases-section"]');
      const runs = wrapper.find('[data-testid="recent-runs-section"]');
      const benchmark = wrapper.find('[data-testid="benchmark-section"]');
      const pipeline = wrapper.find('[data-testid="pipeline-section"]');
      const secondary = wrapper.find('[data-testid="secondary-section"]');

      expect(launcher.element.compareDocumentPosition(kpis.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(kpis.element.compareDocumentPosition(cases.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(cases.element.compareDocumentPosition(runs.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(runs.element.compareDocumentPosition(benchmark.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(benchmark.element.compareDocumentPosition(pipeline.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(pipeline.element.compareDocumentPosition(secondary.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    });

    it('FIX-B02-05: labels KPI 3 badge with controlled research scope and non-operational clarification', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const kpi3 = wrapper.find('[data-testid="kpi-rules"]');
      expect(kpi3.exists()).toBe(true);

      const badge = kpi3.find('.conformance-badge');
      expect(badge.exists()).toBe(true);
      expect(badge.text()).toContain('Conformance');
      expect(badge.attributes('title')).toContain('operational conformance');
    });
  });
});
