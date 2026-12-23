import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import realRouter from '@/router';
import AppHeader from '@/components/layout/AppHeader.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import CommandPalette from '@/components/layout/CommandPalette.vue';
import AppLayout from '@/layouts/AppLayout.vue';
import AnalysisWorkspaceView from '@/views/AnalysisWorkspaceView.vue';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { generationService } from '@/services/generationService';
import { systemService } from '@/services/systemService';
import { FIX_A, FIX_B, installBackend } from './helpers/lineageFixtures';

function makeRouter(initial = '/dashboard') {
  const r = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', redirect: '/dashboard' },
      { path: '/dashboard', component: { template: '<div>Dashboard</div>' } },
      { path: '/workspace', component: AnalysisWorkspaceView },
      { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
      { path: '/generation-runs/:runId', component: { template: '<div>Run Inspector</div>' } },
      { path: '/tickets', component: { template: '<div>Tickets</div>' } },
      { path: '/cases', component: { template: '<div>Cases</div>' } },
      { path: '/rules', component: { template: '<div>Rules</div>' } },
      { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
      { path: '/evaluation', component: { template: '<div>Evaluation</div>' } },
      { path: '/research', component: { template: '<div>Research</div>' } },
      { path: '/research/trace/:runId', name: 'research-trace-detail', component: { template: '<div>Trace</div>' } },
      { path: '/activity', component: { template: '<div>Activity</div>' } },
      { path: '/webhooks', component: { template: '<div>Webhooks</div>' } },
      { path: '/system', component: { template: '<div>System</div>' } },
    ],
  });
  r.push(initial);
  return r;
}

describe('APP-4.3 Batch 1A: shell, header context and Analysis Workspace landing', () => {
  let activeWrappers: Array<{ unmount: () => void }> = [];

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    window.sessionStorage.clear();
    activeWrappers = [];
  });

  afterEach(async () => {
    for (const w of activeWrappers) {
      try {
        w.unmount();
      } catch {
        // ignore unmount errors
      }
    }
    activeWrappers = [];
    await flushPromises();
  });

  describe('AppHeader active investigation context', () => {
    it('idle: explicit "No active investigation", no competing launch button, no fabricated badge', async () => {
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      expect(wrapper.text()).toContain('No active investigation');
      expect(wrapper.find('.quick-launch-btn').exists()).toBe(false);
      expect(wrapper.text()).not.toContain('Launch Case 01');
      expect(wrapper.find('.bell-badge').exists()).toBe(false);
      expect(wrapper.find('.context-action-btn').exists()).toBe(false);
    });

    it('unverified hints are labelled Unverified and offer Review, never Resume or provider claims', async () => {
      const store = useActiveInvestigationStore();
      store.setHints({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      expect(wrapper.find('[data-testid="header-resolution"]').text()).toBe('Unverified');
      expect(wrapper.text()).toContain('Unverified investigation context');
      expect(wrapper.find('.context-action-btn').text()).toContain('Review');
      expect(wrapper.text()).not.toContain('Resume');
      expect(wrapper.find('.provider-pill').exists()).toBe(false);
      expect(wrapper.text()).not.toContain('FROZEN_DEMO');
    });

    it('verified: shows backend title, ticket, provider and a Resume shortcut', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      expect(wrapper.find('[data-testid="header-resolution"]').text()).toBe('Verified');
      expect(wrapper.text()).toContain(FIX_A.title);
      expect(wrapper.text()).toContain('#TICKET-A');
      expect(wrapper.find('.provider-pill').text()).toBe('FROZEN_DEMO');
      const btn = wrapper.find('.context-action-btn');
      expect(btn.text()).toContain('Resume');
      await btn.trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe(`/generation-runs/${FIX_A.runId}`);
    });

    it('INVALID context is announced as invalid and cannot be resumed', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, runId: FIX_B.runId });
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      expect(wrapper.find('[data-testid="header-resolution"]').text()).toBe('Invalid context');
      expect(wrapper.find('.context-action-btn').text()).toContain('Review');
      expect(wrapper.find('.active-investigation-badge').attributes('role')).toBe('group');
    });

    it('clear button has an accessible name and removes the context', async () => {
      const store = useActiveInvestigationStore();
      store.setHints({ runId: FIX_A.runId });
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      const clear = wrapper.find('.context-clear-btn');
      expect(clear.attributes('aria-label')).toBe('Clear active investigation context');
      await clear.trigger('click');
      expect(store.hasHints).toBe(false);
      expect(wrapper.text()).toContain('No active investigation');
    });
  });

  describe('AppSidebar story-first grouping', () => {
    async function mountSidebar(path = '/dashboard', props: Record<string, unknown> = {}) {
      const router = makeRouter(path);
      await router.isReady();
      const wrapper = mount(AppSidebar, { props: { collapsed: false, ...props }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      return wrapper;
    }

    it('groups navigation under DETECTION WORKSPACE / RESEARCH / SYSTEM with labelled groups', async () => {
      const wrapper = await mountSidebar();
      const groups = wrapper.findAll('.nav-group');
      expect(groups).toHaveLength(3);
      expect(groups.map((g) => g.find('.nav-group-heading').text())).toEqual([
        'Detection Workspace',
        'Research',
        'Systems',
      ]);
      groups.forEach((g) => {
        expect(g.attributes('role')).toBe('group');
        const labelId = g.attributes('aria-labelledby') as string;
        expect(g.find(`#${labelId}`).exists()).toBe(true);
      });
      expect(wrapper.find('nav').attributes('aria-label')).toBe('Primary');
    });

    it('lists the approved hierarchy and keeps every original route reachable', async () => {
      const wrapper = await mountSidebar();
      const labels = wrapper.findAll('.nav-link').map((l) => l.text());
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

      const required = ['/dashboard', '/activity', '/tickets', '/cases', '/generation-runs', '/rules', '/evaluation', '/research', '/webhooks', '/system'];
      const names = new Set(realRouter.getRoutes().map((r) => r.path));
      required.forEach((p) => expect(names.has(p)).toBe(true));
      const notifRoute = realRouter.getRoutes().find((r) => r.path === '/notifications');
      expect(notifRoute?.redirect).toBe('/activity');
      expect(names.has('/generation-runs/:runId')).toBe(true);
      expect(names.has('/research/trace/:runId')).toBe(true);
      expect(names.has('/rules/:ruleId')).toBe(true);
      expect(names.has('/workspace')).toBe(true);
    });

    it('marks exactly the active item with aria-current and no glow class on inactive items', async () => {
      const wrapper = await mountSidebar('/rules');
      const current = wrapper.findAll('[aria-current="page"]');
      expect(current).toHaveLength(1);
      expect(current[0].text()).toBe('Detection Rules');
      expect(wrapper.findAll('.nav-link.active')).toHaveLength(1);
    });

    it('treats a run inspector URL as part of the Analysis Workspace', async () => {
      const wrapper = await mountSidebar(`/generation-runs/${FIX_A.runId}`);
      expect(wrapper.find('[aria-current="page"]').text()).toBe('Analysis Workspace');
    });

    it('Generation Runs list is a sub-navigation item', async () => {
      const wrapper = await mountSidebar('/generation-runs');
      const child = wrapper.find('.nav-link.nav-child');
      expect(child.text()).toBe('Generation Runs');
      expect(child.attributes('aria-current')).toBe('page');
    });

    it('collapsed mode keeps accessible names for icon-only buttons and group headings', async () => {
      const wrapper = await mountSidebar('/dashboard', { collapsed: true });
      wrapper.findAll('.nav-link').forEach((l) => {
        expect((l.attributes('aria-label') ?? '').length).toBeGreaterThan(0);
      });
      expect(wrapper.findAll('.nav-group-heading .sr-only')).toHaveLength(3);
    });

    it('navigation buttons are native, keyboard-focusable buttons', async () => {
      const wrapper = await mountSidebar();
      wrapper.findAll('.nav-link').forEach((l) => {
        expect(l.element.tagName).toBe('BUTTON');
        expect(l.attributes('tabindex')).toBeUndefined();
      });
    });

    it('navigates on click', async () => {
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppSidebar, { props: { collapsed: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      const btn = wrapper.findAll('.nav-link').find((l) => l.text() === 'Analysis Workspace')!;
      await btn.trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe('/workspace');
    });
  });

  describe('Analysis Workspace landing', () => {
    async function mountLanding() {
      const router = makeRouter('/workspace');
      await router.isReady();
      const wrapper = mount(AnalysisWorkspaceView, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);
      await flushPromises();
      return { wrapper, router };
    }

    it('has exactly one H1, states that the five-phase workspace belongs to Batch 2, and offers run selection', async () => {
      installBackend();
      const { wrapper } = await mountLanding();
      expect(wrapper.findAll('h1')).toHaveLength(1);
      expect(wrapper.find('h1').text()).toMatch(/Analysis Workspace|Investigation Hub/);
      expect(wrapper.find('[data-testid="batch2-notice"]').text()).toContain('Batch 2');
      expect(wrapper.find('[data-testid="ws-no-context"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="ws-resume"]').exists()).toBe(false);
      expect(wrapper.findAll('tbody tr')).toHaveLength(3);
    });

    it('verified investigation: shows Resume Investigation and a verified rule link', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });
      const { wrapper, router } = await mountLanding();
      expect(wrapper.find('[data-testid="ws-resolution"]').text()).toBe('VERIFIED');
      const resume = wrapper.find('[data-testid="ws-resume"]');
      expect(resume.text()).toBe('Resume Investigation');
      expect(wrapper.text()).toContain('Open verified rule');
      await resume.trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe(`/generation-runs/${FIX_A.runId}`);
    });

    it('partial lineage: explains the gap, offers no Resume, rule marked NOT_AVAILABLE', async () => {
      installBackend([FIX_A], { run: () => ({ rule_id: null }) });
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ runId: FIX_A.runId });
      const { wrapper } = await mountLanding();
      expect(wrapper.find('[data-testid="ws-resolution"]').text()).toBe('PARTIAL');
      expect(wrapper.find('[data-testid="ws-resume"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="ws-open-unverified"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="ws-reasons"]').text()).toContain('no associated Sigma rule');
      expect(wrapper.text()).toContain('NOT_AVAILABLE');
    });

    it('re-verifies stale hints on mount and shows INVALID instead of a resumable context', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      store.setHints({ runId: '99999999-9999-4999-8999-999999999999' });
      const { wrapper } = await mountLanding();
      expect(wrapper.find('[data-testid="ws-resolution"]').text()).toBe('INVALID');
      expect(wrapper.find('[data-testid="ws-resume"]').exists()).toBe(false);
    });

    it('run list failure is an alert with retry; no fabricated rows', async () => {
      installBackend();
      vi.spyOn(generationService, 'listRuns').mockRejectedValue(new Error('boom'));
      const { wrapper } = await mountLanding();
      expect(wrapper.find('[role="alert"]').text()).toContain('Could not load generation runs');
      expect(wrapper.findAll('tbody tr')).toHaveLength(0);
    });

    it('Open run navigates to the run inspector with explicit case/ticket hints', async () => {
      installBackend();
      const { wrapper, router } = await mountLanding();
      await wrapper.findAll('tbody tr')[0].find('button').trigger('click');
      await flushPromises();
      expect(router.currentRoute.value.path).toBe(`/generation-runs/${FIX_A.runId}`);
      expect(router.currentRoute.value.query.ticketId).toBe(FIX_A.ticketBusinessId);
    });

    it('B4-P07: CommandPalette retains historical frozen baseline description for authoritative cases without runtime claim', () => {
      const router = makeRouter();
      const wrapper = mount(CommandPalette, {
        props: { isOpen: true },
        global: { plugins: [router] },
        attachTo: document.body,
      });
      activeWrappers.push(wrapper);

      const bodyText = document.body.textContent || '';
      expect(bodyText).toContain('Frozen baseline cases (01, 02, 03) from research checkpoint f38dd00');
      expect(bodyText).not.toContain('runtime checkpoint f38dd00');
    });

    it('B4-C: AppHeader renders hierarchical breadcrumbs for deep research trace route', async () => {
      const router = makeRouter('/research/trace/run-trace-xyz');
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      const breadcrumbs = wrapper.find('.breadcrumbs-sub-nav');
      expect(breadcrumbs.text()).toContain('Home');
      expect(breadcrumbs.text()).toContain('Generation Runs');
      expect(breadcrumbs.text()).toContain('Run Detail');
      expect(breadcrumbs.text()).toContain('12-Stage Research Trace');
    });

    it('B4-B06: AppHeader labels generation architecture with arch-pill distinct from provider', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppHeader, { props: { isMobileViewport: false }, global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      const archPill = wrapper.find('.arch-pill');
      expect(archPill.exists()).toBe(true);
      expect(archPill.text()).toBe('FROZEN_DEMO');
      expect(archPill.attributes('title')).toBe('Architecture');
    });
  });

  describe('AppLayout Responsive Breakpoints (FIX 1: Desktop >=1280px, Tablet 768px-1279px, Mobile <768px)', () => {
    beforeEach(() => {
      installBackend();
      vi.spyOn(systemService, 'getHealth').mockResolvedValue({
        status: 'HEALTHY',
        application: 'SigmaGen Demonstrator',
        api_version: 'v1',
        research_checkpoint: 'f38dd00',
        app_checkpoint: '2ff3ad7',
        database: 'CONNECTED',
        frozen_demo_available: true,
      });
      vi.spyOn(systemService, 'getCapabilities').mockResolvedValue({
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
      });
    });

    function setWindowWidth(w: number) {
      window.innerWidth = w;
      window.dispatchEvent(new Event('resize'));
    }

    it('1440px (Desktop): expanded sidebar 240px, no hamburger button', async () => {
      setWindowWidth(1440);
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppLayout, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      expect(wrapper.find('.sidebar-expanded').exists()).toBe(true);
      expect(wrapper.find('.sidebar-collapsed').exists()).toBe(false);
      expect(wrapper.find('.mobile-menu-btn').exists()).toBe(false);
      expect(wrapper.find('.app-sidebar').classes()).not.toContain('collapsed');
    });

    it('1024px (Tablet): fixed collapsed rail 72px, no hamburger button', async () => {
      setWindowWidth(1024);
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppLayout, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      expect(wrapper.find('.sidebar-collapsed').exists()).toBe(true);
      expect(wrapper.find('.mobile-menu-btn').exists()).toBe(false);
      expect(wrapper.find('.app-sidebar').classes()).toContain('collapsed');
      expect(wrapper.find('.collapse-btn').exists()).toBe(false); // tablet cannot toggle
    });

    it('900px (Tablet): fixed collapsed rail 72px, no hamburger button', async () => {
      setWindowWidth(900);
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppLayout, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      expect(wrapper.find('.sidebar-collapsed').exists()).toBe(true);
      expect(wrapper.find('.mobile-menu-btn').exists()).toBe(false);
      expect(wrapper.find('.app-sidebar').classes()).toContain('collapsed');
    });

    it('768px (Tablet lower bound): fixed collapsed rail 72px, no hamburger button', async () => {
      setWindowWidth(768);
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppLayout, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      expect(wrapper.find('.sidebar-collapsed').exists()).toBe(true);
      expect(wrapper.find('.mobile-menu-btn').exists()).toBe(false);
      expect(wrapper.find('.app-sidebar').classes()).toContain('collapsed');
    });

    it('767px (Mobile upper bound): off-canvas navigation, hamburger menu button visible', async () => {
      setWindowWidth(767);
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppLayout, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      expect(wrapper.find('.sidebar-mobile').exists()).toBe(true);
      expect(wrapper.find('.mobile-menu-btn').exists()).toBe(true);
      // Sidebar is off-canvas when closed
      expect(wrapper.find('.app-sidebar').exists()).toBe(false);

      // Open mobile sidebar via hamburger
      await wrapper.find('.mobile-menu-btn').trigger('click');
      expect(wrapper.find('.app-sidebar').exists()).toBe(true);
      expect(wrapper.find('.app-sidebar').classes()).toContain('mobile-overlay');
    });

    it('390px (Mobile standard): off-canvas navigation, hamburger menu button visible', async () => {
      setWindowWidth(390);
      const router = makeRouter();
      await router.isReady();
      const wrapper = mount(AppLayout, { global: { plugins: [router] } });
      activeWrappers.push(wrapper);

      expect(wrapper.find('.sidebar-mobile').exists()).toBe(true);
      expect(wrapper.find('.mobile-menu-btn').exists()).toBe(true);
    });
  });
});
