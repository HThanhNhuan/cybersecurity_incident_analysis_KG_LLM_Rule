import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import DashboardView from '@/views/DashboardView.vue';
import AnalysisWorkspaceView from '@/views/AnalysisWorkspaceView.vue';
import InvestigationSelector from '@/components/workspace/InvestigationSelector.vue';
import WorkspaceHeader from '@/components/workspace/WorkspaceHeader.vue';
import { dashboardService } from '@/services/dashboardService';
import { webhookService } from '@/services/webhookService';
import { systemService } from '@/services/systemService';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import { installBackend, FIX_A } from './helpers/lineageFixtures';

const mockSummary = {
  application: {
    ticket_count: 15,
    generation_run_count: 9,
    completed_generation_count: 8,
    failed_generation_count: 1,
    rule_count: 6,
    active_rule_count: 5,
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
    verdict: 'PASS',
  },
  sigma_conformance: {
    scope: '3 rules',
    pysigma_parse_rate: 1.0,
    json_schema_valid_rate: 1.0,
    overall_status: 'PASS',
  },
};

function makeTestRouter(initial = '/dashboard') {
  const r = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/dashboard', component: DashboardView },
      { path: '/workspace', component: AnalysisWorkspaceView },
      { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
      { path: '/generation-runs/:runId', component: { template: '<div>Run</div>' } },
      { path: '/tickets', component: { template: '<div>Tickets</div>' } },
      { path: '/cases', component: { template: '<div>Cases</div>' } },
      { path: '/rules', component: { template: '<div>Rules</div>' } },
      { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
      { path: '/evaluation', component: { template: '<div>Eval</div>' } },
      { path: '/webhooks', component: { template: '<div>Webhooks</div>' } },
      { path: '/system', component: { template: '<div>System</div>' } },
    ],
  });
  r.push(initial);
  return r;
}

describe('Phase 4 Batch 1: Dashboard & Workspace Redesign', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.clearAllMocks();
  });

  describe('Scope A — B01 Dashboard Layout Order (Operational-First)', () => {
    it('renders sections in strict Operational-First order: Launcher -> KPIs -> Cases -> Recent Runs -> Secondary', async () => {
      vi.spyOn(dashboardService, 'getSummary').mockResolvedValue(mockSummary as any);
      vi.spyOn(webhookService, 'list').mockResolvedValue({ items: [], total: 0 } as any);
      vi.spyOn(systemService, 'getCapabilities').mockResolvedValue({} as any);
      vi.spyOn(systemService, 'getHealth').mockResolvedValue({ status: 'HEALTHY' } as any);
      vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([]);
      vi.spyOn(generationService, 'listRuns').mockResolvedValue({ items: [], total: 0 } as any);

      const router = makeTestRouter('/dashboard');
      await router.isReady();

      const wrapper = mount(DashboardView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const launcher = wrapper.find('[data-testid="launcher"]');
      const kpis = wrapper.find('[data-testid="kpi-section"]');
      const cases = wrapper.find('[data-testid="cases-section"]');
      const recentRuns = wrapper.find('[data-testid="recent-runs-section"]');
      const secondary = wrapper.find('[data-testid="secondary-section"]');

      expect(launcher.exists()).toBe(true);
      expect(kpis.exists()).toBe(true);
      expect(cases.exists()).toBe(true);
      expect(recentRuns.exists()).toBe(true);
      expect(secondary.exists()).toBe(true);

      // Verify DOM sequence: Launcher precedes KPIs
      expect(launcher.element.compareDocumentPosition(kpis.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      // KPIs precedes Cases
      expect(kpis.element.compareDocumentPosition(cases.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      // Cases precedes Recent Runs
      expect(cases.element.compareDocumentPosition(recentRuns.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      // Recent Runs precedes Secondary Research
      expect(recentRuns.element.compareDocumentPosition(secondary.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    });
  });

  describe('Scope B — B03 Analysis Workspace Header & Context Switcher Modal', () => {
    it('opens context switcher modal upon clicking Switch Investigation without scrolling to bottom', async () => {
      installBackend([FIX_A]);
      const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      // Workspace persistent header is mounted
      const header = wrapper.findComponent(WorkspaceHeader);
      expect(header.exists()).toBe(true);

      // Check reactive state directly
      expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);

      const modalBackdrop = wrapper.find('[data-testid="selector-modal-backdrop"]');
      expect(modalBackdrop.exists()).toBe(true);
      expect(modalBackdrop.attributes('style')).toContain('display: none');

      // User clicks Switch Investigation button in WorkspaceHeader
      const switchBtn = wrapper.find('[data-testid="ws-switch-btn"]');
      expect(switchBtn.exists()).toBe(true);
      await switchBtn.trigger('click');

      // Modal is now visible
      expect(modalBackdrop.isVisible()).toBe(true);

      // Modal dialog contains InvestigationSelector
      const selectorInModal = modalBackdrop.findComponent(InvestigationSelector);
      expect(selectorInModal.exists()).toBe(true);

      // User clicks close button in modal
      const closeBtn = wrapper.find('[data-testid="close-selector-modal"]');
      expect(closeBtn.exists()).toBe(true);
      await closeBtn.trigger('click');
      await flushPromises();

      // Modal is closed
      expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);
      expect(wrapper.find('[data-testid="selector-modal-backdrop"]').attributes('style')).toContain('display: none');
    });

    it('closes modal on Escape key press', async () => {
      installBackend([FIX_A]);
      const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const switchBtn = wrapper.find('[data-testid="ws-switch-btn"]');
      await switchBtn.trigger('click');
      await flushPromises();

      expect((wrapper.vm as any).isSelectorModalOpen).toBe(true);

      // Dispatch Escape keydown on window
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
      await flushPromises();

      expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);
      expect(wrapper.find('[data-testid="selector-modal-backdrop"]').attributes('style')).toContain('display: none');
    });

    it('focuses close button on open and returns focus to switch button on close', async () => {
      installBackend([FIX_A]);
      const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
        attachTo: document.body,
      });
      await flushPromises();

      const switchBtn = wrapper.find('[data-testid="ws-switch-btn"]');
      (switchBtn.element as HTMLElement).focus();
      expect(document.activeElement).toBe(switchBtn.element);

      await switchBtn.trigger('click');
      await flushPromises();

      // Focus moved to modal close button
      const closeBtn = wrapper.find('[data-testid="close-selector-modal"]');
      expect(document.activeElement).toBe(closeBtn.element);

      // Close modal
      await closeBtn.trigger('click');
      await flushPromises();

      // Focus returned to switch button
      expect(document.activeElement).toBe(switchBtn.element);
      wrapper.unmount();
    });

    it('traps keyboard focus inside modal during Tab and Shift+Tab navigation', async () => {
      installBackend([FIX_A]);
      const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
        attachTo: document.body,
      });
      await flushPromises();

      const switchBtn = wrapper.find('[data-testid="ws-switch-btn"]');
      await switchBtn.trigger('click');
      await flushPromises();

      const dialog = wrapper.find('.selector-modal-dialog');
      expect(dialog.exists()).toBe(true);

      const focusableSelector = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
      const focusables = Array.from(dialog.element.querySelectorAll<HTMLElement>(focusableSelector));
      expect(focusables.length).toBeGreaterThan(1);

      const firstEl = focusables[0];
      const lastEl = focusables[focusables.length - 1];

      // Focus first element, press Shift+Tab -> wraps to last
      firstEl.focus();
      expect(document.activeElement).toBe(firstEl);

      const shiftTabEvent = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true });
      dialog.element.dispatchEvent(shiftTabEvent);
      await flushPromises();
      expect(document.activeElement).toBe(lastEl);

      // Focus last element, press Tab -> wraps to first
      lastEl.focus();
      expect(document.activeElement).toBe(lastEl);

      const tabEvent = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: false, bubbles: true });
      dialog.element.dispatchEvent(tabEvent);
      await flushPromises();
      expect(document.activeElement).toBe(firstEl);

      wrapper.unmount();
    });

    it('selects an investigation from inside modal, loads run, and closes modal', async () => {
      installBackend([FIX_A]);
      const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      const switchBtn = wrapper.find('[data-testid="ws-switch-btn"]');
      await switchBtn.trigger('click');
      await flushPromises();

      expect((wrapper.vm as any).isSelectorModalOpen).toBe(true);

      const targetRun = {
        id: 'c4e32050-b080-5a3c-b26a-8b839e088ba7',
        ticket_business_id: 'TICKET-LLM-002',
        ticket_id: '39357079-7e74-52d4-b5fb-20098196d2b9',
        status: 'COMPLETED',
        current_stage: 'RULE_READY',
      } as any;

      const selector = wrapper.findComponent(InvestigationSelector);
      selector.vm.$emit('select-run', targetRun);
      await flushPromises();

      // Modal closed and selectedRunId updated
      expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);
      expect((wrapper.vm as any).selectedRunId).toBe(targetRun.id);
    });

    describe('Final Accessibility Micro-Fix: getFocusableElements and Focus Trap Boundaries', () => {
      it('excludes hidden elements (display:none, visibility:hidden, visibility:collapse, and hidden ancestors)', async () => {
        installBackend([FIX_A]);
        const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
        await router.isReady();

        const wrapper = mount(AnalysisWorkspaceView, {
          global: { plugins: [router] },
        });
        await flushPromises();

        const vm = wrapper.vm as any;
        const testContainer = document.createElement('div');

        // 1. Visible valid button
        const btnVisible = document.createElement('button');
        btnVisible.textContent = 'Visible';
        testContainer.appendChild(btnVisible);

        // 2. Element with display: none
        const btnDisplayNone = document.createElement('button');
        btnDisplayNone.style.display = 'none';
        btnDisplayNone.textContent = 'Display None';
        testContainer.appendChild(btnDisplayNone);

        // 3. Element with visibility: hidden
        const btnVisHidden = document.createElement('button');
        btnVisHidden.style.visibility = 'hidden';
        btnVisHidden.textContent = 'Vis Hidden';
        testContainer.appendChild(btnVisHidden);

        // 4. Element with visibility: collapse
        const btnVisCollapse = document.createElement('button');
        btnVisCollapse.style.visibility = 'collapse';
        btnVisCollapse.textContent = 'Vis Collapse';
        testContainer.appendChild(btnVisCollapse);

        // 5. Element inside hidden ancestor
        const hiddenParent = document.createElement('div');
        hiddenParent.style.display = 'none';
        const btnInHiddenParent = document.createElement('button');
        btnInHiddenParent.textContent = 'In Hidden Parent';
        hiddenParent.appendChild(btnInHiddenParent);
        testContainer.appendChild(hiddenParent);

        // 6. Element inside visibility hidden ancestor
        const visHiddenParent = document.createElement('div');
        visHiddenParent.style.visibility = 'hidden';
        const btnInVisHiddenParent = document.createElement('button');
        btnInVisHiddenParent.textContent = 'In Vis Hidden Parent';
        visHiddenParent.appendChild(btnInVisHiddenParent);
        testContainer.appendChild(visHiddenParent);

        document.body.appendChild(testContainer);

        const focusables = vm.getFocusableElements(testContainer);
        expect(focusables).toHaveLength(1);
        expect(focusables[0]).toBe(btnVisible);

        testContainer.remove();
        wrapper.unmount();
      });

      it('excludes disabled, aria-disabled, fieldset[disabled], inert, and aria-hidden elements', async () => {
        installBackend([FIX_A]);
        const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
        await router.isReady();

        const wrapper = mount(AnalysisWorkspaceView, {
          global: { plugins: [router] },
        });
        await flushPromises();

        const vm = wrapper.vm as any;
        const testContainer = document.createElement('div');

        // 1. Valid link
        const validLink = document.createElement('a');
        validLink.href = '#test';
        validLink.textContent = 'Valid Link';
        testContainer.appendChild(validLink);

        // 2. Disabled button
        const disabledBtn = document.createElement('button');
        disabledBtn.disabled = true;
        testContainer.appendChild(disabledBtn);

        // 3. aria-disabled button
        const ariaDisabledBtn = document.createElement('button');
        ariaDisabledBtn.setAttribute('aria-disabled', 'true');
        testContainer.appendChild(ariaDisabledBtn);

        // 4. Input inside disabled fieldset
        const fieldset = document.createElement('fieldset');
        fieldset.disabled = true;
        const inputInFieldset = document.createElement('input');
        fieldset.appendChild(inputInFieldset);
        testContainer.appendChild(fieldset);

        // 5. Button inside inert container
        const inertDiv = document.createElement('div');
        inertDiv.setAttribute('inert', '');
        const inertBtn = document.createElement('button');
        inertDiv.appendChild(inertBtn);
        testContainer.appendChild(inertDiv);

        // 6. Button inside aria-hidden container
        const ariaHiddenDiv = document.createElement('div');
        ariaHiddenDiv.setAttribute('aria-hidden', 'true');
        const ariaHiddenBtn = document.createElement('button');
        ariaHiddenDiv.appendChild(ariaHiddenBtn);
        testContainer.appendChild(ariaHiddenDiv);

        document.body.appendChild(testContainer);

        const focusables = vm.getFocusableElements(testContainer);
        expect(focusables).toHaveLength(1);
        expect(focusables[0]).toBe(validLink);

        testContainer.remove();
        wrapper.unmount();
      });

      it('focuses dialog container with tabindex="-1" when modal has no interactive elements', async () => {
        installBackend([FIX_A]);
        const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
        await router.isReady();

        const wrapper = mount(AnalysisWorkspaceView, {
          global: { plugins: [router] },
          attachTo: document.body,
        });
        await flushPromises();

        const vm = wrapper.vm as any;
        const dialogEl = wrapper.find('.selector-modal-dialog').element as HTMLElement;

        // Temporarily disable/hide all focusables inside dialog
        const allFocusables = Array.from(dialogEl.querySelectorAll<HTMLElement>('button, a, input, select, textarea, [tabindex]'));
        allFocusables.forEach(el => {
          if (el !== dialogEl) {
            el.setAttribute('disabled', 'true');
            el.setAttribute('tabindex', '-1');
            el.style.display = 'none';
          }
        });

        // Open modal
        vm.openSelectorModal();
        await flushPromises();

        expect(vm.isSelectorModalOpen).toBe(true);
        // Focus fell back to dialog container
        expect(document.activeElement).toBe(dialogEl);

        // Pressing Tab when no interactive elements exist prevents default and retains dialog focus
        const tabEvent = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
        dialogEl.dispatchEvent(tabEvent);
        await flushPromises();

        expect(tabEvent.defaultPrevented).toBe(true);
        expect(document.activeElement).toBe(dialogEl);

        // Pressing Shift+Tab retains dialog focus
        const shiftTabEvent = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true });
        dialogEl.dispatchEvent(shiftTabEvent);
        await flushPromises();

        expect(shiftTabEvent.defaultPrevented).toBe(true);
        expect(document.activeElement).toBe(dialogEl);

        wrapper.unmount();
      });

      it('restores focus cleanly when closed via Escape, close button, or backdrop click', async () => {
        installBackend([FIX_A]);
        const router = makeTestRouter('/workspace?runId=' + FIX_A.runId);
        await router.isReady();

        const wrapper = mount(AnalysisWorkspaceView, {
          global: { plugins: [router] },
          attachTo: document.body,
        });
        await flushPromises();

        const switchBtn = wrapper.find('[data-testid="ws-switch-btn"]');
        const switchEl = switchBtn.element as HTMLElement;

        // Case 1: Close via close button
        switchEl.focus();
        await switchBtn.trigger('click');
        await flushPromises();
        expect((wrapper.vm as any).isSelectorModalOpen).toBe(true);

        const closeBtn = wrapper.find('[data-testid="close-selector-modal"]');
        await closeBtn.trigger('click');
        await flushPromises();
        expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);
        expect(document.activeElement).toBe(switchEl);

        // Case 2: Close via Escape key
        switchEl.focus();
        await switchBtn.trigger('click');
        await flushPromises();
        expect((wrapper.vm as any).isSelectorModalOpen).toBe(true);

        window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        await flushPromises();
        expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);
        expect(document.activeElement).toBe(switchEl);

        // Case 3: Close via backdrop click
        switchEl.focus();
        await switchBtn.trigger('click');
        await flushPromises();
        expect((wrapper.vm as any).isSelectorModalOpen).toBe(true);

        const backdrop = wrapper.find('[data-testid="selector-modal-backdrop"]');
        await backdrop.trigger('click');
        await flushPromises();
        expect((wrapper.vm as any).isSelectorModalOpen).toBe(false);
        expect(document.activeElement).toBe(switchEl);

        wrapper.unmount();
      });
    });
  });
});
