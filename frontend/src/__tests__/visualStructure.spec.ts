import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';
import DashboardView from '@/views/DashboardView.vue';
import TicketsView from '@/views/TicketsView.vue';
import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';
import GenerationRunsView from '@/views/GenerationRunsView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import RulesCatalogView from '@/views/RulesCatalogView.vue';
import RuleDetailView from '@/views/RuleDetailView.vue';
import EvaluationView from '@/views/EvaluationView.vue';
import ResearchTraceAblationView from '@/views/ResearchTraceAblationView.vue';
import ResearchTraceDetailView from '@/views/ResearchTraceDetailView.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import { dashboardService } from '@/services/dashboardService';
import { webhookService } from '@/services/webhookService';
import { systemService } from '@/services/systemService';
import { ticketService } from '@/services/ticketService';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import { ruleService } from '@/services/ruleService';
import { replayService } from '@/services/replayService';
import { evaluationService } from '@/services/evaluationService';
import { useSystemStore } from '@/stores/system';
import type { DashboardSummaryResponse } from '@/types/dashboard';
import type { WebhookDeliveryListResponse } from '@/types/webhooks';
import type { CapabilitiesResponse, HealthResponse } from '@/types/system';
import type { TicketListResponse, TicketResponse } from '@/types/tickets';
import type { GenerationRunResponse } from '@/types/generation';
import type { RuleDetailResponse, RuleListResponse } from '@/types/rules';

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
    scope: '3 frozen representative cases',
    research_checkpoint: 'f38dd00',
    macro_precision: 0.8889,
    macro_recall: 1.0,
    macro_f1: 0.9333,
    macro_fpr: 0.1111,
    leakage_status: 'UNRESOLVED',
    verdict: 'PASS WITH PARTIAL EVALUATION',
    note: 'Metrics derived from controlled procedure-derived benchmark.',
  },
  sigma_conformance: {
    scope: '3 / 3 frozen representative rules',
    pysigma_parse_rate: 1.0,
    json_schema_valid_rate: 1.0,
    overall_status: 'PASS',
  },
};

const mockWebhooks: WebhookDeliveryListResponse = {
  items: [],
  total: 0,
  limit: 5,
  offset: 0,
};

const mockCapabilities: CapabilitiesResponse = {
  frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo.' },
  live_generation: { status: 'LIMITED', description: 'Live generation.' },
  replay: { status: 'AVAILABLE', description: 'Telemetry replay.' },
  controlled_evaluation: { status: 'AVAILABLE', description: 'Evaluation.' },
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
  application: 'SigmaGen Demonstrator',
  api_version: 'v1',
  research_checkpoint: 'f38dd00',
  app_checkpoint: '2ff3ad7',
  database: 'CONNECTED',
  frozen_demo_available: true,
};

const mockTicket: TicketResponse = {
  id: 't-1',
  ticket_id: 'TC-101',
  title: 'Test Incident Ticket',
  severity: 'HIGH',
  status: 'INGESTED',
  raw_content: 'Raw threat text',
  raw_hash: 'abc123hash',
  observables: [],
  quality_gate_result: {},
  created_at: '2026-11-05T12:00:00Z',
  updated_at: '2026-11-05T12:00:00Z',
};

const mockTicketList: TicketListResponse = {
  items: [mockTicket],
  total: 1,
  limit: 10,
  offset: 0,
};

describe('APP-4B.V1 Visual Structure & Mockup-Locked Design System', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    const systemStore = useSystemStore();
    systemStore.health = mockHealth;

    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', redirect: '/dashboard' },
        { path: '/dashboard', component: DashboardView },
        { path: '/tickets', component: TicketsView },
        { path: '/cases', component: { template: '<div>Cases</div>' } },
        { path: '/generation-runs', component: GenerationRunsView },
        { path: '/generation-runs/:runId', component: GenerationRunDetailView },
        { path: '/rules', component: RulesCatalogView },
        { path: '/rules/:ruleId', component: RuleDetailView },
        { path: '/evaluation', component: EvaluationView },
        { path: '/research', component: ResearchTraceAblationView },
        { path: '/research/trace/:runId', component: ResearchTraceDetailView },
        { path: '/activity', component: { template: '<div>Activity</div>' } },
      ],
    });

    vi.spyOn(dashboardService, 'getSummary').mockResolvedValue(mockSummary);
    vi.spyOn(webhookService, 'list').mockResolvedValue(mockWebhooks);
    vi.spyOn(systemService, 'getHealth').mockResolvedValue(mockHealth);
    vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(mockCapabilities);
    vi.spyOn(ticketService, 'list').mockResolvedValue(mockTicketList);
    vi.spyOn(ticketService, 'get').mockResolvedValue(mockTicket);
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
    vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [], total: 0, limit: 5, offset: 0 });
    vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => ({
      id,
      ticket_id: 'ticket-vis-default',
      mode: 'FROZEN_DEMO',
      status: 'COMPLETED',
      current_stage: 'RULE_READY',
      research_checkpoint: 'f38dd00',
      authoritative_case_id: null,
      generation_architecture: 'FROZEN_DEMO',
      error_code: null,
      safe_error_message: null,
      started_at: '2026-01-01T00:00:00Z',
      completed_at: '2026-01-01T00:05:00Z',
      steps: [],
      evidence_snapshot: null,
      detection_specification: null,
    } as any));
  });

  describe('1. Dashboard Story-First Visual Structure (APP-4.3 Batch 1A)', () => {
    it('renders compact launcher (no legacy PageHero) with a single H1', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('.page-hero').exists()).toBe(false);
      expect(wrapper.findAll('h1')).toHaveLength(1);
      expect(wrapper.find('h1').text()).toBe('Analyze Incidents. Generate Detection Rules.');
      expect(wrapper.find('[data-testid="launcher"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('SigmaGen / Detection Engineering');
    });

    it('retains exactly 3 backend KPI counts with accurate labels and zero fabricated trend indicators', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const kpis = wrapper.findAll('.kpi-row .kpi');
      expect(kpis).toHaveLength(3);

      expect(kpis[0].text()).toContain('Security incidents (tickets)');
      expect(kpis[0].find('.sf-value').text()).toBe('12');

      expect(kpis[1].text()).toContain('Generation runs');
      expect(kpis[1].find('.sf-value').text()).toBe('8');

      expect(kpis[2].text()).toContain('Active Sigma rules (catalog status)');
      expect(kpis[2].find('.sf-value').text()).toBe('4');
      expect(kpis[2].text()).toContain('not a deployment claim');

      // Prohibits fake operational KPIs and fake trend percentages
      expect(wrapper.text()).not.toContain('Evaluation Success');
      const text = wrapper.text();
      ['+12.4%', '+28.7%', '+4.1 pp', '+17.3%', '↑'].forEach((s) => expect(text).not.toContain(s));
    });

    it('renders exactly one visually dominant primary CTA in the launcher', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const primary = wrapper.findAll('.sf-btn-primary');
      expect(primary).toHaveLength(1);
      expect(primary[0].text()).toBe('Start Investigation');
    });

    it('keeps secondary research and system panels accessible behind progressive disclosure', async () => {
      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const toggles = wrapper.findAll('.sf-disclosure-toggle');
      expect(toggles).toHaveLength(2);
      expect(toggles[0].attributes('aria-expanded')).toBe('false');
      expect(toggles[1].attributes('aria-expanded')).toBe('false');

      const text = wrapper.text();
      expect(text).toContain('Research benchmark & Sigma conformance');
      expect(text).toContain('System, activity & integrations');
    });
  });

  describe('2. Tickets Visual Structure & Ingestion Contract', () => {
    it('renders PageHero with eyebrow, authoritative title, and 3-step process strip', async () => {
      const wrapper = mount(TicketsView, {
        global: {
          plugins: [router],
          stubs: { Teleport: true },
        },
      });
      await flushPromises();

      const hero = wrapper.find('.page-hero');
      expect(hero.exists()).toBe(true);
      expect(hero.find('.hero-title').text()).toBe('Security Tickets');
      expect(hero.text()).toContain('TICKET INGESTION & DETECTION ENGINEERING');
      expect(hero.find('.hero-process-strip').exists()).toBe(true);
      expect(hero.text()).toContain('Ticket');
      expect(hero.text()).toContain('Generation Run');
      expect(hero.text()).toContain('Rule Ready');
    });

    it('ingestion modal dialog exposes exactly 4 required form inputs', async () => {
      const wrapper = mount(TicketsView, {
        global: {
          plugins: [router],
          stubs: { Teleport: true },
        },
      });
      await flushPromises();

      // Open modal
      const ingestBtn = wrapper
        .findAll('button')
        .find((b) => b.text().includes('Ingest Ticket'));
      await ingestBtn?.trigger('click');
      await flushPromises();

      const dialog = wrapper.find('[role="dialog"]');
      expect(dialog.exists()).toBe(true);

      const formControls = dialog.findAll('input, select, textarea');
      expect(formControls).toHaveLength(4);

      expect(dialog.find('#field-ticket-id').exists()).toBe(true);
      expect(dialog.find('#field-title').exists()).toBe(true);
      expect(dialog.find('#field-severity').exists()).toBe(true);
      expect(dialog.find('#field-raw-content').exists()).toBe(true);
    });

    it('contains zero forbidden mockup actions (Bulk Ingest, Archive, Delete, Edit)', async () => {
      const wrapper = mount(TicketsView, {
        global: {
          plugins: [router],
          stubs: { Teleport: true },
        },
      });
      await flushPromises();

      const buttonTexts = wrapper.findAll('button').map((b) => b.text().toLowerCase());
      expect(buttonTexts.some((t) => t.includes('bulk ingest'))).toBe(false);
      expect(buttonTexts.some((t) => t.includes('archive'))).toBe(false);
      expect(buttonTexts.some((t) => t.includes('delete'))).toBe(false);
      expect(buttonTexts.some((t) => t.includes('edit ticket'))).toBe(false);
    });
  });

  describe('3. Global Shell Navigation Fidelity', () => {
    it('sidebar renders Story-First grouped navigation items with all original routes preserved', () => {
      const wrapper = mount(AppSidebar, {
        props: { collapsed: false },
        global: { plugins: [router] },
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
    });

    it('sidebar footer renders research demonstrator metadata and decorative wave motif', () => {
      const systemStore = useSystemStore();
      systemStore.health = {
        status: 'HEALTHY',
        application: 'Grounded CTI Detection Engineering Demonstrator',
        api_version: 'v1',
        research_checkpoint: 'f38dd00',
        app_checkpoint: '2ff3ad7',
        database: 'CONNECTED',
        frozen_demo_available: true,
      };

      const wrapper = mount(AppSidebar, {
        props: { collapsed: false },
        global: { plugins: [router] },
      });

      expect(wrapper.text().toUpperCase()).toContain('RESEARCH DEMONSTRATOR');
      expect(wrapper.text()).toContain('f38dd00');
      expect(wrapper.find('.footer-wave').exists()).toBe(true);
    });

    it('sidebar footer renders em-dash when health checkpoint is uninitialized and does not fabricate f38dd00', () => {
      const systemStore = useSystemStore();
      systemStore.health = null;

      const wrapper = mount(AppSidebar, {
        props: { collapsed: false },
        global: { plugins: [router] },
      });

      expect(wrapper.find('.checkpoint-badge').text()).toBe('#—');
      expect(wrapper.text()).not.toContain('f38dd00');
    });
  });

  describe('4. Authoritative Cases Visual Structure (/cases)', () => {
    beforeEach(() => {
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([
        {
          case_id: 'case_01_powershell_encoded',
          ticket_id: 'TICKET-LLM-001',
          title: 'Suspicious Encoded PowerShell Execution',
          severity: 'HIGH',
          logical_rule_id: 'LR-WIN-PS-001',
          research_checkpoint: 'f38dd00',
          generation_run_id: null,
          rule_id: null,
          generation_architecture: 'FROZEN_DEMO',
          replay_status: 'NO_MATCH',
          evaluation_status: 'EVALUATED',
          cti_sources: ['MITRE ATT&CK T1059.001'],
        },
      ]);
      vi.spyOn(caseService, 'getAuthoritative').mockResolvedValue({
        case_id: 'case_01_powershell_encoded',
        ticket_id: 'TICKET-LLM-001',
        logical_rule_id: 'LR-WIN-PS-001',
        title: 'Suspicious Encoded PowerShell Execution',
        severity: 'HIGH',
        threat_behavior: 'Adversary executes obfuscated base64 encoded command string via powershell.exe -EncodedCommand.',
        cti_sources: ['MITRE ATT&CK T1059.001'],
        research_checkpoint: 'f38dd00',
        generation_architecture: 'FROZEN_DEMO',
        generation_run_id: null,
        rule_id: null,
        replay_status: 'NO_MATCH',
        evaluation_status: 'EVALUATED',
        known_scientific_limitations: ['Synthetic evtx fixture.'],
      });
    });

    it('renders Benchmark Library header, E2 cohort table, Legacy tab layout, and zero legacy aggregate cards', async () => {
      vi.spyOn(caseService, 'listFrozenE2').mockResolvedValue([]);
      const wrapper = mount(AuthoritativeCasesView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      // Benchmark Library compact header & E2 tab
      expect(wrapper.find('.benchmark-library-page').exists()).toBe(true);
      expect(wrapper.text()).toContain('Benchmark Library');
      expect(wrapper.find('[data-testid="tab-e2-research"]').exists()).toBe(true);

      // Switch to Legacy Frozen Demo tab and verify layout & selected card
      await wrapper.find('[data-testid="tab-legacy-demo"]').trigger('click');
      await flushPromises();

      expect(wrapper.find('.cases-layout').exists()).toBe(true);
      expect(wrapper.find('.cases-list-column').exists()).toBe(true);
      expect(wrapper.find('.cases-detail-column').exists()).toBe(true);

      const selectedItem = wrapper.find('.case-card.is-selected');
      expect(selectedItem.exists()).toBe(true);
      expect(selectedItem.text()).toContain('case_01_powershell_encoded');

      // Zero legacy unsupported aggregate cards
      const text = wrapper.text();
      expect(text).not.toContain('Replay Tool Errors');
      expect(text).not.toContain('Partially Evaluated');
      expect(text).not.toContain('Fully Evaluated');
    });
  });

  describe('5. Generation Runs Visual Structure & Contract Fidelity (/generation-runs)', () => {
    const mockVisualRun: GenerationRunResponse = {
      id: 'run-visual-101',
      ticket_id: 'TC-101',
      mode: 'LIVE_GENERATION',
      status: 'COMPLETED',
      current_stage: 'RULE_READY',
      research_checkpoint: 'f38dd00',
      authoritative_case_id: null,
      generation_architecture: 'KG_ASSISTED',
      error_code: null,
      safe_error_message: null,
      started_at: '2026-11-05T12:00:00Z',
      completed_at: '2026-11-05T12:00:02Z',
      steps: [
        {
          id: 'step-1',
          generation_run_id: 'run-visual-101',
          stage_name: 'CREATED',
          step_order: 1,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 10,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: null,
          created_at: '2026-11-05T12:00:00Z',
        },
      ],
      evidence_snapshot: null,
      detection_specification: null,
    };

    beforeEach(() => {
      vi.spyOn(generationService, 'get').mockResolvedValue(mockVisualRun);
    });

    it('landing view renders PageHero with eyebrow, title, and metadata badges', async () => {
      const wrapper = mount(GenerationRunsView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      const hero = wrapper.findComponent({ name: 'PageHero' });
      expect(hero.exists()).toBe(true);
      expect(wrapper.text()).toContain('DETERMINISTIC SIGMA GENERATION • RUN INSPECTOR');
      expect(wrapper.text()).toContain('Generation Runs');
      expect(wrapper.text()).toContain('12 CANONICAL');
    });

    it('landing view renders lookup form, recent local IDs list, and architecture matrix without unsupported filters', async () => {
      const wrapper = mount(GenerationRunsView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      expect(wrapper.find('.lookup-form').exists()).toBe(true);
      expect(wrapper.find('.stages-matrix').exists()).toBe(true);

      const text = wrapper.text();
      expect(text).toContain('Inspect by Run ID');
      expect(text).toContain('Recent Local Run IDs');
      expect(text).not.toContain('Last 7 Days');
      expect(text).not.toContain('All Statuses');
      expect(text).not.toContain('Sort by Time');
    });

    it('detail view renders PageHero, sidebar column, and inspector workspace with 12-stage PipelineStepper', async () => {
      vi.spyOn(generationService, 'getE2Investigation').mockResolvedValue({} as any);
      await router.push('/generation-runs/run-visual-101');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      expect(wrapper.find('.gen-detail-page').exists()).toBe(true);
      expect(wrapper.find('.summary-cards-grid').exists()).toBe(true);
      expect(wrapper.find('.pipeline-groups-grid').exists()).toBe(true);
      expect(wrapper.find('.tabs-bar').exists()).toBe(true);

      // Verify no fake validation percentages or fabricated Sigma rule content
      const text = wrapper.text();
      expect(text).not.toContain('93.6%');
      expect(text).not.toContain('title: Sigma Rule');
      expect(text).not.toContain('logsource:');
    });
  });

  describe('6. Sigma Rules Visual Structure & Read-Only Artifact Fidelity (/rules)', () => {
    const mockVisualRuleDetail: RuleDetailResponse = {
      id: 'rule-vis-001',
      logical_rule_id: 'LR-WIN-VIS-001',
      version: 1,
      title: 'Visual Test Sigma Rule',
      level: 'high',
      status: 'ACTIVE',
      artifact_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      authoritative_case_id: 'case_01_powershell_encoded',
      created_at: '2026-11-05T12:00:03Z',
      generation_run_id: 'run-vis-001',
      detection_specification_id: 'spec-vis-001',
      sigma_yaml: 'title: Visual Test Rule\nlevel: high',
      manifest: { compiler: '1.0' },
      artifact_path: 'rules/visual.yml',
      validations: [],
      translations: [],
    };

    beforeEach(() => {
      vi.spyOn(ruleService, 'list').mockResolvedValue({
        items: [mockVisualRuleDetail],
        total: 1,
        limit: 10,
        offset: 0,
      });
      vi.spyOn(ruleService, 'get').mockResolvedValue(mockVisualRuleDetail);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
    });

    it('rules catalog renders PageHero, filter toolbar, and DataTable without mutation controls', async () => {
      await router.push('/rules');
      await router.isReady();

      const wrapper = mount(RulesCatalogView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
      expect(wrapper.text()).toContain('DETERMINISTIC DETECTION ARTIFACTS • SIGMA RULES');
      expect(wrapper.text()).toContain('Sigma Rules');
      expect(wrapper.find('.rules-toolbar').exists()).toBe(true);
      expect(wrapper.findComponent({ name: 'DataTable' }).exists()).toBe(true);

      // Verify no mutation controls
      const text = wrapper.text().toLowerCase();
      expect(text).not.toContain('create rule');
      expect(text).not.toContain('edit rule');
      expect(text).not.toContain('delete rule');
    });

    it('rule detail renders focal YAML viewer, conformance region, translation history, and compilation manifest without editor controls or fake scores', async () => {
      await router.push('/rules/rule-vis-001');
      await router.isReady();

      const wrapper = mount(RuleDetailView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
      expect(wrapper.find('.status-cards-grid').exists()).toBe(true);
      expect(wrapper.find('.yaml-focal-card').exists()).toBe(true);
      expect(wrapper.text()).toContain('Authoritative Sigma YAML');
      expect(wrapper.text()).toContain('Compilation Manifest');
      expect(wrapper.text()).toContain('Artifact Lineage Metadata');
      expect(wrapper.text()).toContain('External Sigma Conformance');
      expect(wrapper.text()).toContain('SIEM Translation History');

      // Verify read-only: no textarea editor or mutation controls
      expect(wrapper.find('textarea').exists()).toBe(false);
      const text = wrapper.text().toLowerCase();
      expect(text).not.toContain('edit rule');
      expect(text).not.toContain('delete rule');
      expect(text).not.toContain('validate rule');
      expect(text).not.toContain('translate now');

      // Verify no fake validation percentages
      expect(wrapper.text()).not.toContain('93.6%');
      expect(wrapper.text()).not.toContain('Validation Score');
    });
  });

  describe('7. Replay & Scientific Evaluation Visual Structure (/evaluation)', () => {
    const mockReplayVisual = {
      id: 'rep-vis-001',
      rule_id: 'rule-vis-001',
      replay_status: 'PASS',
      telemetry_source: 'sysmon_logs.json',
      events_evaluated: 200,
      match_count: 2,
      execution_error_count: 0,
      raw_matches: [],
      executed_at: '2026-11-06T00:00:00Z',
    };

    const mockEvalVisualAvailable = {
      id: 'eval-vis-001',
      rule_id: 'rule-vis-001',
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
      leakage_status: 'CLEAN',
      tp: 5,
      fp: 1,
      tn: 20,
      fn: 0,
      precision: 0.8333,
      recall: 1.0,
      f1_score: 0.9091,
      false_positive_rate: 0.0476,
      evidence_card_json: null,
      evaluated_at: '2026-11-06T00:00:00Z',
    };

    const mockEvalVisualUnavailable = {
      id: 'eval-vis-002',
      rule_id: 'rule-vis-001',
      evaluation_status: 'GROUND_TRUTH_UNAVAILABLE',
      ground_truth_status: 'GROUND_TRUTH_UNAVAILABLE',
      benchmark_type: 'NONE',
      leakage_status: 'UNRESOLVED',
      tp: null,
      fp: null,
      tn: null,
      fn: null,
      precision: null,
      recall: null,
      f1_score: null,
      false_positive_rate: null,
      evidence_card_json: null,
      evaluated_at: '2026-11-06T00:00:00Z',
    };

    beforeEach(() => {
      vi.spyOn(replayService, 'listForRule').mockResolvedValue([mockReplayVisual]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([mockEvalVisualAvailable]);
      vi.spyOn(evaluationService, 'listDatasets').mockResolvedValue([]);
      vi.spyOn(ruleService, 'get').mockResolvedValue(null as any);
    });

    it('evaluation workbench renders PageHero, dual-tab nav, replay workbench, and no fake accuracy or readiness badges', async () => {
      await router.push('/evaluation?rule_id=rule-vis-001');
      await router.isReady();

      const wrapper = mount(EvaluationView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      // PageHero exists with authoritative title and process strip
      expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
      expect(wrapper.text()).toContain('Replay & Evaluation');
      expect(wrapper.find('.process-strip-container').exists()).toBe(true);

      // Replay & Evaluation two-tab structure exists
      expect(wrapper.find('#tab-replay').exists()).toBe(true);
      expect(wrapper.find('#tab-evaluation').exists()).toBe(true);

      // Replay workbench region exists
      expect(wrapper.find('.replay-panel').exists()).toBe(true);
      expect(wrapper.text()).toContain('TELEMETRY REPLAY EXECUTION');
      expect(wrapper.text()).toContain('Replay History');

      // No fake accuracy or production readiness badges
      const text = wrapper.text().toLowerCase();
      expect(text).not.toContain('accuracy');
      expect(text).not.toContain('production ready');
      expect(text).not.toContain('production validated');
      expect(text).not.toContain('100% accurate');
    });

    it('evaluation workbench renders ConfusionMatrix when ground truth is AVAILABLE, and GROUND_TRUTH_UNAVAILABLE replaces it when missing', async () => {
      await router.push('/evaluation?rule_id=rule-vis-001');
      await router.isReady();

      const wrapper = mount(EvaluationView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      // Switch to evaluation tab
      await wrapper.find('#tab-evaluation').trigger('click');
      await flushPromises();

      // Evaluation workbench region exists
      expect(wrapper.find('.evaluation-panel').exists()).toBe(true);
      expect(wrapper.text()).toContain('SCIENTIFIC BENCHMARK EVALUATION');
      expect(wrapper.text()).toContain('Evaluation History');

      // ConfusionMatrix focal region appears with valid ground truth
      expect(wrapper.findComponent({ name: 'ConfusionMatrix' }).exists()).toBe(true);
      expect(wrapper.text()).toContain('PRECISION');
      expect(wrapper.text()).toContain('RECALL');
      expect(wrapper.text()).toContain('F1 SCORE');
      expect(wrapper.text()).toContain('FALSE POSITIVE RATE');

      // When ground truth is unavailable, matrix is replaced by GROUND_TRUTH_UNAVAILABLE
      (evaluationService.listForRule as any).mockResolvedValueOnce([mockEvalVisualUnavailable]);
      const store = (wrapper.vm as any).store;
      store.selectedEvaluation = null;
      await store.loadEvaluationHistory();
      await flushPromises();

      expect(wrapper.findComponent({ name: 'ConfusionMatrix' }).exists()).toBe(false);
      expect(wrapper.text()).toContain('GROUND TRUTH UNAVAILABLE');
    });
  });

  describe('8. Research Trace & Controlled Ablation Visual Structure (/research & /research/trace/:runId)', () => {
    const mockTraceVisual: any = {
      trace_version: '1.0.0-research',
      generation_run_id: 'run-vis-trace-001',
      ticket_id: 'TC-SEC-VIS-101',
      mode: 'LIVE_GENERATION',
      generation_architecture: 'KG_ASSISTED',
      generation_run_status: 'COMPLETED',
      created_at: '2026-11-06T08:00:00Z',
      st1: {
        quality_gate_result: { gate_passed: true },
        observable_count: 2,
        observable_types: ['process_name'],
        normalized_observable_summaries: [{ type: 'process_name', value: 'powershell.exe' }],
        severity: 'HIGH',
      },
      st2: {
        canonical_entity_ids: ['canonical:powershell'],
        attack_technique_ids: ['T1059.001'],
        query_text: 'Persisted ST-2 query string',
        grounded_reference_count: 2,
        enrichment_status: 'ENRICHED',
      },
      retrieval: {
        retrieval_status: 'COMPLETED',
        retrieved_count: 1,
        top_evidence_ids: ['ev-vis-1'],
        evidence_items: [
          {
            evidence_id: 'ev-vis-1',
            source_dataset: 'attack_patterns',
            source_uri: 'https://attack.mitre.org/techniques/T1059/001',
            retrieval_score: 0.985,
            canonical_entity_id: 'canonical:powershell',
            rank: 1,
            exact_match: true,
            bm25_score: 12.5,
            dense_score: 0.92,
            rrf_score: 0.045,
          },
        ],
      },
      knowledge_graph: {
        kg_execution_status: 'COMPLETED',
        seed_ids: ['seed-1'],
        candidate_node_ids: ['cand-node-vis'],
        discovered_evidence_ids: ['disc-1'],
        path_count: 1,
        edge_count: 1,
        bounded_hop_depth: 2,
        path_explanations: ['powershell -> spawns -> cmd'],
        traversed_edges: [
          {
            source_node: 'node:powershell',
            relation: 'spawns',
            target_node: 'node:cmd',
          },
        ],
      },
      fusion: {
        fusion_status: 'COMPLETED',
        bundle_id: 'bundle-vis-1',
        bundle_hash: 'hash-vis-1',
        supporting_evidence_ids: ['ev-vis-1'],
        secondary_evidence_ids: [],
        conflict_information: null,
        candidate_count: 2,
        selected_evidence_count: 1,
        provenance_summaries: [{ source: 'retrieval', count: 1 }],
      },
      grounding: {
        grounding_status: 'GROUNDED',
        required_fields: ['CommandLine', 'Image'],
        required_log_sources: ['process_creation'],
      },
      context: {
        context_status: 'BUILT',
        included_evidence_ids: ['ev-vis-1'],
        included_attack_techniques: ['T1059.001'],
        required_fields: ['CommandLine'],
        required_log_sources: ['process_creation'],
        evidence_item_count: 1,
        bounded_token_estimate: '1200 tokens',
      },
      llm_draft: {
        draft_status: 'GENERATED',
        provider_class: 'MockProvider',
        provider_mode: 'deterministic',
        model_identifier: 'model-v1',
        draft_generated: true,
        draft_title: 'Detection Draft Title',
        draft_evidence_ids: ['ev-vis-1'],
        draft_attack_technique_ids: ['T1059.001'],
      },
      validation: {
        validation_status: 'PASSED',
        confidence: 0.96,
        validation_issue_count: 0,
        public_validation_reasons: ['Validation verified successfully.'],
      },
      sigma: {
        rule_id: 'rule-vis-sig-001',
        logical_rule_id: 'LOG-RULE-001',
        version: 1,
        status: 'COMPILED',
        sigma_title: 'PowerShell Detection Rule',
        sigma_level: 'HIGH',
        sigma_logsource: { category: 'process_creation', product: 'windows' },
        rule_artifact_path: 'outputs/rules/rule-vis.yml',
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

    const mockAblationVisual: any = {
      experiment_id: 'exp-vis-001',
      ticket_id: 'TC-SEC-VIS-101',
      ticket_fingerprint: 'fp-vis-101',
      provider_mode: 'deterministic_mock',
      flat_run_id: 'run-vis-flat-001',
      kg_run_id: 'run-vis-kg-001',
      flat_metrics: {
        retrieved_evidence_count: 1,
        unique_evidence_count: 1,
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
        retrieved_evidence_count: 1,
        unique_evidence_count: 3,
        fusion_supporting_evidence_count: 2,
        attack_technique_coverage: ['T1059.001'],
        kg_candidate_count: 4,
        kg_path_count: 1,
        context_evidence_count: 2,
        spec_verification_status: 'VERIFIED',
        sigma_conformance_status: 'CONFORMANT',
        generation_completed_status: 'COMPLETED',
      },
      evidence_difference: {
        upstream_retrieval_identical: true,
        delta_kg_candidates: 4,
        delta_kg_paths: 1,
        kg_only_fusion_evidence_count: 1,
      },
      scientific_claims_supported: ['KG-Assisted expanded candidate nodes.'],
      scientific_claims_rejected: ['KG-Assisted improves ground-truth accuracy.'],
      summary: 'Controlled comparison completed under identical upstream retrieval.',
    };

    it('/research landing renders PageHero, process strip, mode tabs, and lookup region', async () => {
      await router.push('/research');
      await router.isReady();

      const wrapper = mount(ResearchTraceAblationView, {
        global: { plugins: [router], stubs: { RouterLink: true } },
      });
      await flushPromises();

      expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
      expect(wrapper.text()).toContain('Research Trace & Controlled Ablation');
      expect(wrapper.find('.hero-process-strip').exists()).toBe(true);
      expect(wrapper.text()).toContain('PERSISTED TRACE');
      expect(wrapper.text()).toContain('CONTROLLED ABLATION');
      expect(wrapper.text()).toContain('READ ONLY');

      expect(wrapper.find('#tab-trace').exists()).toBe(true);
      expect(wrapper.find('#tab-ablation').exists()).toBe(true);
      expect(wrapper.find('#trace-run-id-input').exists()).toBe(true);
      expect(wrapper.text()).toContain('Persisted Research Trace Lookup');
    });

    it('/research/trace/:runId renders 12-stage stepper, retrieval table, KGEdgeTable with NO weight column, and NO arbitrary graph canvas', async () => {
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue(mockTraceVisual);
      await router.push('/research/trace/run-vis-trace-001');
      await router.isReady();

      const wrapper = mount(ResearchTraceDetailView, {
        global: { plugins: [router], stubs: { RouterLink: false } },
      });
      await flushPromises();

      expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
      expect(wrapper.text()).toContain('12-Stage Research Integration Trace');
      expect(wrapper.text()).toContain('run-vis-trace-001');
      expect(wrapper.text()).toContain('TC-SEC-VIS-101');

      const stageNodes = wrapper.findAll('.stage-node');
      expect(stageNodes.length).toBe(12);
      expect(wrapper.text()).toContain('TRACE DATA NOT SEPARATELY PERSISTED');

      expect(wrapper.find('#section-retrieval').exists()).toBe(true);
      expect(wrapper.find('.evidence-table').exists()).toBe(true);
      expect(wrapper.text()).toContain('ev-vis-1');

      expect(wrapper.find('#section-knowledge_graph').exists()).toBe(true);
      const edgeTable = wrapper.findComponent({ name: 'KGEdgeTable' });
      expect(edgeTable.exists()).toBe(true);
      expect(edgeTable.text()).toContain('node:powershell');
      expect(edgeTable.text()).toContain('spawns');
      expect(edgeTable.text()).toContain('node:cmd');
      const ths = edgeTable.findAll('th').map((th) => th.text());
      expect(ths).not.toContain('Weight');

      expect(wrapper.find('canvas').exists()).toBe(false);

      expect(wrapper.find('#section-fusion').exists()).toBe(true);
      expect(wrapper.find('#section-grounding').exists()).toBe(true);
      expect(wrapper.find('#section-context').exists()).toBe(true);
      expect(wrapper.find('#section-grounding').text()).not.toContain('Grounding Score');

      expect(wrapper.find('#section-validation').exists()).toBe(true);
      expect(wrapper.find('#section-validation').text()).toContain('Validated Confidence');
      expect(wrapper.find('#section-sigma').exists()).toBe(true);
      expect(wrapper.find('#section-conformance').exists()).toBe(true);
    });

    it('Controlled Ablation renders comparative table, supported/rejected panels, and summary', async () => {
      vi.spyOn(ticketService, 'runAblation').mockResolvedValue(mockAblationVisual);
      await router.push('/research');
      await router.isReady();

      const wrapper = mount(ResearchTraceAblationView, {
        global: { plugins: [router], stubs: { RouterLink: true } },
      });
      await flushPromises();

      await wrapper.find('#tab-ablation').trigger('click');
      const store = (wrapper.vm as any).store;
      store.ablation = mockAblationVisual;
      await flushPromises();

      expect(wrapper.text()).toContain('exp-vis-001');
      expect(wrapper.text()).toContain('Upstream Retrieval: IDENTICAL');

      expect(wrapper.findComponent({ name: 'AblationTable' }).exists()).toBe(true);

      expect(wrapper.find('.supported-panel').exists()).toBe(true);
      expect(wrapper.find('.rejected-panel').exists()).toBe(true);
      expect(wrapper.text()).toContain('KG-Assisted expanded candidate nodes.');
      expect(wrapper.text()).toContain('KG-Assisted improves ground-truth accuracy.');

      expect(wrapper.text()).toContain('Controlled comparison completed under identical upstream retrieval.');
    });
  });
});

