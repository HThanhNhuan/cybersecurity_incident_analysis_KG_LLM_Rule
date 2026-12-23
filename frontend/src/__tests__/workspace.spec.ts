/**
 * workspace.spec.ts
 * Comprehensive unit & integration tests for SigmaGen AW-01 Research Pipeline Workspace (V06 Redesign).
 *
 * Verifies:
 * 1. Compact Hero banner (single H1 "Analysis Workspace", eyebrow, tags, evidence selector, compact status)
 * 2. Research Pillar Pipeline (3 connected pillars: CTI Analysis → Knowledge Graph → LLM Engineering)
 * 3. Architecture routing & KG bypass verification (No-KG route bypasses KG, corpus counts unchanged)
 * 4. 5-phase methodology workflow strip (01..05)
 * 5. Investigation Run Registry (search, status/mode/stage filters, architecture column, pagination, actions)
 * 6. Authoritative Benchmark Cases (CASE-01, CASE-02, CASE-03 in 1 horizontal row)
 * 7. Decoupled full-corpus provenance & invariant protection
 */
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import AnalysisWorkspaceView from '@/views/AnalysisWorkspaceView.vue';
import InvestigationSelector from '@/components/workspace/InvestigationSelector.vue';
import InvestigationHero from '@/components/workspace/landing/InvestigationHero.vue';
import ResearchPillarPipeline from '@/components/workspace/landing/ResearchPillarPipeline.vue';
import IncidentWorkflowMap from '@/components/workspace/landing/IncidentWorkflowMap.vue';
import AuthoritativeBenchmarkCards from '@/components/workspace/landing/AuthoritativeBenchmarkCards.vue';
import InvestigationRunRegistry from '@/components/workspace/landing/InvestigationRunRegistry.vue';

import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';

const mockRuns: GenerationRunResponse[] = [
  {
    id: 'run-1111-1111-1111-1111',
    ticket_id: 'tkt-1',
    ticket_business_id: 'TICKET-LIVE-E2E-002',
    ticket_title: 'Credential Access via Suspicious PowerShell',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    mode: 'LIVE_GENERATION',
    generation_architecture: 'A0_BASELINE',
    steps: [],
  },
  {
    id: 'run-2222-2222-2222-2222',
    ticket_id: 'tkt-2',
    ticket_business_id: 'TICKET-DEMO-LIVE-PWSH-001',
    ticket_title: 'PowerShell Download Cradle',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    mode: 'LIVE_GENERATION',
    generation_architecture: 'A1_KG',
    steps: [],
  },
  {
    id: 'run-3333-3333-3333-3333',
    ticket_id: 'tkt-3',
    ticket_business_id: 'TICKET-DEMO-LIVE-001',
    ticket_title: 'Failed Generation Attempt',
    status: 'FAILED',
    current_stage: 'DRAFT_GENERATED',
    mode: 'LIVE_GENERATION',
    generation_architecture: 'A2_FEEDS',
    steps: [],
  },
  {
    id: 'run-4444-4444-4444-4444',
    ticket_id: 'tkt-4',
    ticket_business_id: 'TICKET-TEST-RUNDLL32-01',
    ticket_title: 'Rundll32 Execution',
    status: 'FAILED',
    current_stage: 'CONTEXT_BUILT',
    mode: 'FROZEN_DEMO',
    generation_architecture: 'A0_BASELINE',
    steps: [],
  },
  {
    id: 'run-5555-5555-5555-5555',
    ticket_id: 'tkt-5',
    ticket_business_id: 'TICKET-FROZEN-CASE-01',
    ticket_title: 'Suspicious Encoded PowerShell Execution',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    mode: 'FROZEN_DEMO',
    generation_architecture: 'A0_BASELINE',
    authoritative_case_id: 'case_01_powershell_encoded',
    steps: [],
  },
  {
    id: 'run-6666-6666-6666-6666',
    ticket_id: 'tkt-6',
    ticket_business_id: 'TICKET-FROZEN-CASE-02',
    ticket_title: 'Scheduled Task Persistence',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    mode: 'FROZEN_DEMO',
    generation_architecture: 'A1_KG',
    authoritative_case_id: 'case_02_scheduled_task',
    steps: [],
  },
  {
    id: 'run-7777-7777-7777-7777',
    ticket_id: 'tkt-7',
    ticket_business_id: 'TICKET-EXTRA-07',
    ticket_title: 'Extra seventh run',
    status: 'FAILED',
    current_stage: 'SPEC_VERIFIED',
    mode: 'LIVE_GENERATION',
    generation_architecture: 'A1_KG',
    steps: [],
  },
] as unknown as GenerationRunResponse[];

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { template: '<div>home</div>' } },
      { path: '/workspace', component: AnalysisWorkspaceView },
      { path: '/cases', component: { template: '<div>cases</div>' } },
      { path: '/generation-runs/:runId', component: { template: '<div>run</div>' } },
      { path: '/tickets', component: { template: '<div>tickets</div>' } },
      { path: '/rules', component: { template: '<div>rules</div>' } },
    ],
  });
}

describe('SigmaGen AW-01 Research Pipeline Workspace (V06 Implementation)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.spyOn(generationService, 'listRuns').mockResolvedValue({
      items: mockRuns,
      total: 54,
      limit: 100,
      offset: 0,
    });
    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('InvestigationHero Component (Compact Hero)', () => {
    it('renders single H1 with Analysis Workspace title, eyebrow and subtitle', () => {
      const wrapper = mount(InvestigationHero);
      expect(wrapper.find('h1').text()).toBe('Analysis Workspace');
      expect(wrapper.find('[data-testid="aw-eyebrow"]').text()).toContain('SIGMAGEN / GROUNDED DETECTION ENGINEERING');
      expect(wrapper.find('.aw-hero-subtitle').text()).toContain('Understand threats. Connect knowledge. Engineer detection.');

      const tags = wrapper.findAll('.aw-tag');
      expect(tags).toHaveLength(3);
      expect(tags[0].text()).toBe('CTI Analysis');
      expect(tags[1].text()).toBe('Knowledge Graph');
      expect(tags[2].text()).toBe('LLM Engineering');
    });

    it('renders evidence preview selector and compact status when empty', () => {
      const wrapper = mount(InvestigationHero);
      const select = wrapper.find('[data-testid="evidence-preview-select"]');
      expect(select.exists()).toBe(true);
      expect(wrapper.find('[data-testid="ws-no-context"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('No active investigation');
    });

    it('renders compact active investigation details with resume and clear buttons', () => {
      const wrapper = mount(InvestigationHero, {
        props: {
          activeTicketId: 'TICKET-LIVE-E2E-002',
          activeRunId: 'run-1111-1111-1111-1111',
          activeResolution: 'PARTIAL',
          activeStage: 'RULE_READY',
        },
      });
      expect(wrapper.find('[data-testid="ws-context"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="ws-resolution"]').text()).toBe('PARTIAL');
      expect(wrapper.text()).toContain('TICKET-LIVE-E2E-002');
      expect(wrapper.find('[data-testid="ws-resume-btn"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="ws-clear-btn"]').exists()).toBe(true);
    });

    it('emits browse-runs when clicking Browse investigations button', async () => {
      const wrapper = mount(InvestigationHero);
      await wrapper.find('[data-testid="btn-browse-registry"]').trigger('click');
      expect(wrapper.emitted('browse-runs')).toHaveLength(1);
    });
  });

  describe('ResearchPillarPipeline Component (3 Connected Pillars)', () => {
    it('renders all three research pillars with titles, roles and SVG visual boxes', () => {
      const router = makeRouter();
      const wrapper = mount(ResearchPillarPipeline, {
        global: { plugins: [router] },
      });
      expect(wrapper.find('[data-testid="research-pillar-pipeline"]').exists()).toBe(true);

      const p1 = wrapper.find('[data-testid="pillar-cti"]');
      expect(p1.text()).toContain('01');
      expect(p1.text()).toContain('CTI Analysis');
      expect(p1.text()).toContain('How is the incident understood?');
      expect(p1.find('svg').exists()).toBe(true);
      expect(p1.text()).toContain('—');
      expect(p1.text()).toContain('Tickets');

      const p2 = wrapper.find('[data-testid="pillar-kg"]');
      expect(p2.text()).toContain('02');
      expect(p2.text()).toContain('Knowledge Graph');
      expect(p2.text()).toContain('What knowledge is connected?');
      expect(p2.find('svg').exists()).toBe(true);
      expect(p2.text()).toContain('—');
      expect(p2.text()).toContain('Evidence snapshots');

      const p3 = wrapper.find('[data-testid="pillar-llm"]');
      expect(p3.text()).toContain('03');
      expect(p3.text()).toContain('LLM Engineering');
      expect(p3.text()).toContain('How are rules generated and verified?');
      expect(p3.find('svg').exists()).toBe(true);
      expect(p3.text()).toContain('—');
      expect(p3.text()).toContain('Specs');
    });

    it('displays standard conceptual routing explanation by default', () => {
      const router = makeRouter();
      const wrapper = mount(ResearchPillarPipeline, {
        props: { evidenceScope: 'corpus' },
        global: { plugins: [router] },
      });
      const routing = wrapper.find('#routing');
      expect(routing.text()).toContain('Conceptual routing: CTI → KG (where applicable) → LLM. Not execution progress.');
      expect(wrapper.find('[data-testid="pillar-kg"]').classes()).not.toContain('bypass');
    });

    it('displays No-KG bypass state and updates routing explanation when evidenceScope is "no"', () => {
      const router = makeRouter();
      const wrapper = mount(ResearchPillarPipeline, {
        props: { evidenceScope: 'no' },
        global: { plugins: [router] },
      });
      const p2 = wrapper.find('[data-testid="pillar-kg"]');
      expect(p2.classes()).toContain('bypass');
      expect(p2.text()).toContain('BYPASSED');

      const routing = wrapper.find('#routing');
      expect(routing.text()).toContain('Conceptual No-KG route: CTI → LLM; KG bypassed. Corpus counts unchanged.');
    });

    it('displays detail message and emits explore when clicking explore buttons', async () => {
      const router = makeRouter();
      const wrapper = mount(ResearchPillarPipeline, {
        global: { plugins: [router] },
      });

      const kgBtn = wrapper.find('[data-testid="explore-kg-btn"]');
      await kgBtn.trigger('click');
      expect(wrapper.emitted('explore')).toHaveLength(1);
      expect(wrapper.emitted('explore')![0][0]).toBe(1);

      const status = wrapper.find('[data-testid="pillar-detail-status"]');
      expect(status.exists()).toBe(true);
      expect(status.text()).toContain('Requires actual traversed triples and path explanations');
    });
  });

  describe('IncidentWorkflowMap Component (Methodology Strip)', () => {
    it('renders 5 methodology phases in correct order', () => {
      const wrapper = mount(IncidentWorkflowMap);
      const hexes = wrapper.findAll('.hex');
      expect(hexes).toHaveLength(5);
      expect(hexes[0].text()).toBe('01');
      expect(hexes[1].text()).toBe('02');
      expect(hexes[2].text()).toBe('03');
      expect(hexes[3].text()).toBe('04');
      expect(hexes[4].text()).toBe('05');

      const titles = wrapper.findAll('.step-title');
      expect(titles[0].text()).toBe('Intake');
      expect(titles[1].text()).toBe('Intelligence');
      expect(titles[2].text()).toBe('Proposal');
      expect(titles[3].text()).toBe('Verification');
      expect(titles[4].text()).toBe('Evaluation');
    });

    it('includes architecture overview disclaimer', () => {
      const wrapper = mount(IncidentWorkflowMap);
      expect(wrapper.find('.workflow-notice').text()).toContain('Architecture overview');
    });
  });

  describe('AuthoritativeBenchmarkCards Component (Horizontal 3-Column Grid)', () => {
    const mockCases = [
      {
        caseId: 'CASE-01',
        backendCaseId: 'case_01_powershell_encoded',
        ticketId: 'TICKET-LLM-001',
        title: 'Suspicious Encoded PowerShell Execution',
        technique: 'T1059.001',
        arm: 'Arm A0 (Baseline Direct LLM)',
        desc: 'Encoded command cradle downloading remote payload.',
        sampleRunId: 'run-case-01',
        isLiveApi: true,
      },
      {
        caseId: 'CASE-02',
        backendCaseId: 'case_02_scheduled_task',
        ticketId: 'TICKET-ST2-002',
        title: 'Scheduled Task Persistence via Schtasks',
        technique: 'T1053.005',
        arm: 'Arm A1 (Knowledge Graph)',
        desc: 'Creation of persistent recurring task.',
        sampleRunId: 'run-case-02',
        isLiveApi: true,
      },
      {
        caseId: 'CASE-03',
        backendCaseId: 'case_03_c2_network_connection',
        ticketId: 'TICKET-DS-003',
        title: 'Suspicious Outbound C2 Network Connection',
        technique: 'T1071.001',
        arm: 'Arm A2 (DigitalSide Threat Feed)',
        desc: 'Outbound network communication to known malicious IP.',
        sampleRunId: 'run-case-03',
        isLiveApi: true,
      },
    ];

    it('renders 3 benchmark cards with MITRE techniques in horizontal grid', () => {
      const router = makeRouter();
      const wrapper = mount(AuthoritativeBenchmarkCards, {
        props: {
          cases: mockCases,
          casesLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.findAll('.case-card')).toHaveLength(3);
      expect(wrapper.find('[data-testid="case-card-case-01"]').text()).toContain('T1059.001');
      expect(wrapper.find('[data-testid="case-card-case-02"]').text()).toContain('T1053.005');
      expect(wrapper.find('[data-testid="case-card-case-03"]').text()).toContain('T1071.001');

      expect(wrapper.findAll('.investigate-btn')).toHaveLength(3);
    });

    it('emits investigate when clicking Investigate button on CASE-01', async () => {
      const router = makeRouter();
      const wrapper = mount(AuthoritativeBenchmarkCards, {
        props: {
          cases: mockCases,
          casesLoading: false,
        },
        global: { plugins: [router] },
      });

      const btn = wrapper.find('[data-testid="investigate-case_01_powershell_encoded"]');
      expect(btn.exists()).toBe(true);
      await btn.trigger('click');

      expect(wrapper.emitted('investigate')).toHaveLength(1);
      expect(wrapper.emitted('investigate')![0][0]).toEqual(mockCases[0]);
    });
  });

  describe('InvestigationRunRegistry Component', () => {
    it('renders search input, filter dropdowns, architecture column, and pagination', () => {
      const wrapper = mount(InvestigationRunRegistry, {
        props: {
          runs: mockRuns,
          runsLoading: false,
          runsError: null,
          runsTotal: 54,
        },
      });

      expect(wrapper.find('.registry-search-input').exists()).toBe(true);
      expect(wrapper.findAll('.filter-select')).toHaveLength(3);
      expect(wrapper.find('.th-arch').exists()).toBe(true);
      expect(wrapper.find('.th-mode').exists()).toBe(true);

      // Page size is 6, so 6 rows shown on page 1
      const rows = wrapper.findAll('tbody tr');
      expect(rows).toHaveLength(6);
    });

    it('displays formatted architecture labels', () => {
      const wrapper = mount(InvestigationRunRegistry, {
        props: {
          runs: mockRuns,
          runsLoading: false,
          runsError: null,
          runsTotal: 54,
        },
      });

      const archCell = wrapper.find('[data-testid="run-arch-run-1111-1111-1111-1111"]');
      expect(archCell.text()).toContain('A0 · Baseline');

      const kgCell = wrapper.find('[data-testid="run-arch-run-2222-2222-2222-2222"]');
      expect(kgCell.text()).toContain('A1 · Knowledge Graph');
    });

    it('filters rows dynamically by search query', async () => {
      const wrapper = mount(InvestigationRunRegistry, {
        props: {
          runs: mockRuns,
          runsLoading: false,
          runsError: null,
          runsTotal: 54,
        },
      });

      const search = wrapper.find('.registry-search-input');
      await search.setValue('Rundll32');

      const rows = wrapper.findAll('tbody tr');
      expect(rows).toHaveLength(1);
      expect(rows[0].text()).toContain('TICKET-TEST-RUNDLL32-01');
    });

    it('filters rows by status', async () => {
      const wrapper = mount(InvestigationRunRegistry, {
        props: {
          runs: mockRuns,
          runsLoading: false,
          runsError: null,
          runsTotal: 54,
        },
      });

      const statusSelect = wrapper.findAll('.filter-select')[1];
      await statusSelect.setValue('FAILED');

      const rows = wrapper.findAll('tbody tr');
      expect(rows).toHaveLength(3); // 3 failed runs in mockRuns
      rows.forEach((r) => expect(r.text()).toContain('FAILED'));
    });

    it('navigates pagination cleanly', async () => {
      const wrapper = mount(InvestigationRunRegistry, {
        props: {
          runs: mockRuns,
          runsLoading: false,
          runsError: null,
          runsTotal: 54,
        },
      });

      // Page 0 has 6 runs, Page 1 should have 1 run (total 7 runs)
      const nextBtn = wrapper.findAll('.page-nav-btn')[1];
      expect(nextBtn.attributes('disabled')).toBeUndefined();
      await nextBtn.trigger('click');

      const rows = wrapper.findAll('tbody tr');
      expect(rows).toHaveLength(1);
      expect(rows[0].text()).toContain('TICKET-EXTRA-07');
    });

    it('emits select-run when clicking row action button', async () => {
      const wrapper = mount(InvestigationRunRegistry, {
        props: {
          runs: mockRuns,
          runsLoading: false,
          runsError: null,
          runsTotal: 54,
        },
      });

      const actionBtn = wrapper.find('[data-testid="select-run-run-1111-1111-1111-1111"]');
      expect(actionBtn.exists()).toBe(true);
      await actionBtn.trigger('click');

      expect(wrapper.emitted('select-run')).toHaveLength(1);
      expect(wrapper.emitted('select-run')![0][0]).toEqual(mockRuns[0]);
    });
  });

  describe('Full Landing View Integration (AW-01 V06)', () => {
    it('mounts AnalysisWorkspaceView landing with single H1 "Analysis Workspace" and 3-pillar pipeline', async () => {
      const router = makeRouter();
      await router.push('/workspace');
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Exactly one H1 for accessibility
      const h1List = wrapper.findAll('h1');
      expect(h1List).toHaveLength(1);
      expect(h1List[0].text()).toBe('Analysis Workspace');

      // Hub components exist
      expect(wrapper.find('[data-testid="aw01-investigation-hub"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="research-pillar-pipeline"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="pillar-cti"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="pillar-kg"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="pillar-llm"]').exists()).toBe(true);

      // Verify separate 4-card summary was removed from the DOM
      expect(wrapper.find('[data-testid="kpi-recorded-runs"]').exists()).toBe(false);

      // Compact status shows empty state by default
      expect(wrapper.find('[data-testid="ws-no-context"]').exists()).toBe(true);
    });
  });
});
