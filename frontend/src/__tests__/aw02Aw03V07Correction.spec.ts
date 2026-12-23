import { describe, it, expect, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import WorkspaceHeader from '../components/workspace/WorkspaceHeader.vue';
import TechnicalAuditDrawer from '../components/workspace/TechnicalAuditDrawer.vue';
import Phase1Intake from '../components/workspace/Phase1Intake.vue';
import { useActiveInvestigationStore } from '../stores/activeInvestigation';

const router = createRouter({
  history: createMemoryHistory(),
  routes: [
    { path: '/', component: { template: '<div></div>' } },
    { path: '/workspace', component: { template: '<div></div>' } },
    { path: '/generation-runs/:id', component: { template: '<div></div>' } },
    { path: '/rules/:id', component: { template: '<div></div>' } },
  ],
});

describe('SIGMAGEN_AW02_AW03_V07_CORRECTION_01 Regression Suite', () => {
  let store: ReturnType<typeof useActiveInvestigationStore>;

  beforeEach(() => {
    setActivePinia(createPinia());
    store = useActiveInvestigationStore();
  });

  const mockRun: any = {
    id: 'run-test-01-uuid-12345678',
    ticket_id: 'tkt-test-1',
    ticket_business_id: 'TKT-TEST-001',
    authoritative_case_id: 'case_01_powershell_encoded',
    mode: 'FROZEN_DEMO',
    generation_architecture: 'BASELINE_DIRECT',
    status: 'COMPLETED',
    started_at: '2026-11-26T10:00:00Z',
    completed_at: '2026-11-26T10:00:05Z',
    failure_stage: null,
    failure_reason: null,
    final_output_rule_id: 'rule-test-01',
    steps: [
      {
        stage_name: 'INTAKE_COMPLETED',
        step_order: 1,
        status: 'SUCCESS',
        duration_ms: 120,
      },
    ],
  };

  const mockTrace: any = {
    generation_run_id: 'run-test-01-uuid-12345678',
    trace_id: 'trace-test-01',
    started_at: '2026-11-26T10:00:00Z',
    completed_at: '2026-11-26T10:00:05Z',
    final_status: 'COMPLETED',
    retrieval_status: 'SUCCESS',
    retrieved_count: 5,
    edge_count: 8,
    bounded_token_estimate: 1200,
    stage_latencies_ms: {
      INTAKE_COMPLETED: 120,
      RETRIEVAL_COMPLETED: 350,
      KG_COMPLETED: 200,
      FUSION_COMPLETED: 150,
      CONTEXT_BUILT: 80,
      DRAFT_GENERATED: 1100,
      VERIFICATION_COMPLETED: 400,
      EVALUATION_COMPLETED: 300,
      RULE_READY: 50,
    },
    retrieved_nodes: [],
    retrieved_edges: [],
    verification_records: [],
    evaluation_records: [],
  };

  const mockTicket: any = {
    id: 'tkt-test-1',
    ticket_id: 'TKT-LLM-001',
    title: 'Suspicious PowerShell Execution',
    severity: 'HIGH',
    status: 'COMPLETED',
    raw_content: 'powershell.exe -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==',
    source: 'EDR-ALERT',
    created_at: '2026-11-26T09:50:00Z',
    raw_hash: 'a1b2c3d4e5f678901234567890abcdef1234567890abcdef1234567890abcdef',
    quality_gate_result: {
      passed: true,
      quality_score: 0.95,
      observable_validity_score: 0.9,
      content_signal_score: 1.0,
      warnings: [],
      quality_gate_diagnostics: [],
    },
    observables: [
      { type: 'process_name', value: 'powershell.exe', canonical_entity_id: 'c-proc-1' },
      { type: 'command_line', value: '-enc JABj...', canonical_entity_id: null },
    ],
  };

  describe('P0 — Technical Audit Drawer interactions & behavior', () => {
    it('WorkspaceHeader emits toggle-audit-drawer when Technical Audit is clicked', async () => {
      const wrapper = mount(WorkspaceHeader, {
        props: {
          runId: mockRun.id,
          ticketBusinessId: mockRun.ticket_business_id,
          lineageStatus: 'VERIFIED',
          isAuditOpen: false,
        },
        global: {
          plugins: [router],
        },
      });

      const auditBtn = wrapper.find('[data-testid="ws-audit-toggle"]');
      expect(auditBtn.exists()).toBe(true);

      await auditBtn.trigger('click');
      expect(wrapper.emitted('toggle-audit-drawer')).toHaveLength(1);
    });

    it('TechnicalAuditDrawer closes on Escape key', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          isOpen: true,
          run: mockRun,
        },
        global: {
          plugins: [router],
        },
        attachTo: document.body,
      });

      expect(wrapper.find('[data-testid="technical-audit-drawer"]').exists()).toBe(true);

      const event = new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape' });
      window.dispatchEvent(event);

      expect(wrapper.emitted('close')).toHaveLength(1);
      wrapper.unmount();
    });

    it('TechnicalAuditDrawer closes on close button click without double toggle', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          isOpen: true,
          run: mockRun,
        },
        global: {
          plugins: [router],
        },
      });

      const closeBtn = wrapper.find('[data-testid="close-audit-drawer"]');
      expect(closeBtn.exists()).toBe(true);

      await closeBtn.trigger('click');
      expect(wrapper.emitted('close')).toHaveLength(1);
      expect(wrapper.emitted('toggle')).toBeUndefined();
    });

    it('TechnicalAuditDrawer resets selected stage when run id changes', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          isOpen: true,
          run: mockRun,
        },
        global: {
          plugins: [router],
        },
      });

      const stageItems = wrapper.findAll('.stage-item');
      if (stageItems.length > 2) {
        await stageItems[2].trigger('click');
        expect((wrapper.vm as any).selectedStageIndex).toBe(2);
      }

      await wrapper.setProps({
        run: {
          ...mockRun,
          id: 'run-different-id-999',
        },
      });

      expect((wrapper.vm as any).selectedStageIndex).toBe(0);
    });
  });

  describe('P1 — Architecture, Mode & Badges Presentation', () => {
    it('filters out execution modes (FROZEN_DEMO, LIVE_GENERATION) from runtime architecture badge', () => {
      store.hints.caseId = 'case_01_powershell_encoded';

      const wrapper = mount(WorkspaceHeader, {
        props: {
          runId: mockRun.id,
          ticketBusinessId: mockRun.ticket_business_id,
          generationArchitecture: 'FROZEN_DEMO',
          executionMode: 'FROZEN_DEMO',
          lineageStatus: 'VERIFIED',
          isAuditOpen: false,
        },
        global: {
          plugins: [router],
        },
      });

      const archBadge = wrapper.find('[data-testid="ws-arch-val"]');
      expect(archBadge.exists()).toBe(true);
      expect(archBadge.text()).toContain('A0 · Baseline Direct LLM');
      expect(archBadge.text()).not.toContain('FROZEN_DEMO');
    });

    it('displays INVALID LINEAGE CONTEXT badge when lineageStatus is INVALID', () => {
      const wrapper = mount(WorkspaceHeader, {
        props: {
          runId: mockRun.id,
          ticketBusinessId: mockRun.ticket_business_id,
          lineageStatus: 'INVALID',
          isAuditOpen: false,
        },
        global: {
          plugins: [router],
        },
      });

      expect(wrapper.find('[data-testid="ws-case-badge"]').text()).toContain('INVALID LINEAGE CONTEXT');
    });

    it('displays compact run ID with tooltip and copy button', () => {
      const wrapper = mount(WorkspaceHeader, {
        props: {
          runId: mockRun.id,
          ticketBusinessId: mockRun.ticket_business_id,
          lineageStatus: 'VERIFIED',
          isAuditOpen: false,
        },
        global: {
          plugins: [router],
        },
      });

      const runBadge = wrapper.find('[data-testid="ws-run-badge"]');
      expect(runBadge.text()).toContain('#run-test…');
      expect(wrapper.find('[data-testid="ws-copy-run-btn"]').exists()).toBe(true);
    });
  });

  describe('P1 — ST-1 Quality Gate Semantics & Provenance', () => {
    it('displays PASS_WITH_WARNINGS with warning style when warnings exist', () => {
      const warningTicket: any = {
        ...mockTicket,
        quality_gate_result: {
          status: 'PASS_WITH_WARNINGS',
          passed: true,
          quality_score: 0.78,
          observable_validity_score: 0.7,
          content_signal_score: 0.8,
          warnings: ['Missing command-line arguments in raw text'],
          quality_gate_diagnostics: ['Low observable diversity'],
        },
      };

      const wrapper = mount(Phase1Intake, {
        props: {
          ticket: warningTicket,
          run: mockRun,
          researchTrace: mockTrace,
        },
      });

      expect(wrapper.find('[data-testid="p1-status-badge"]').text()).toContain('PASS_WITH_WARNINGS');
      expect(wrapper.find('.chip-warn').exists()).toBe(true);
      expect(wrapper.text()).toContain('Missing command-line arguments in raw text');
    });

    it('displays IMPORTED_FROZEN provenance for frozen benchmark runs', () => {
      const wrapper = mount(Phase1Intake, {
        props: {
          ticket: mockTicket,
          run: mockRun,
          researchTrace: mockTrace,
        },
      });

      expect(wrapper.find('.gatebody').text()).toContain('IMPORTED_FROZEN');
    });

    it('formats observables ledger with proper singular/plural text', () => {
      const ticketWithOneObs: any = {
        ...mockTicket,
        observables: [
          { type: 'process_name', value: 'powershell.exe', canonical_entity_id: 'c-proc-1' },
        ],
      };

      const wrapper = mount(Phase1Intake, {
        props: {
          ticket: ticketWithOneObs,
          run: mockRun,
          researchTrace: mockTrace,
        },
      });

      expect(wrapper.find('#ledgercount').text()).toBe('1 record');
    });
  });

  describe('P1 — Duration Summary & Timestamp Anomaly Handling', () => {
    it('rejects reversed timestamps with N/A (Reversed) instead of clamping to 0ms', () => {
      const reversedRun: any = {
        ...mockRun,
        started_at: '2026-11-26T10:00:10Z',
        completed_at: '2026-11-26T10:00:05Z',
      };

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          isOpen: true,
          run: reversedRun,
        },
        global: {
          plugins: [router],
        },
      });

      expect((wrapper.vm as any).wallClockInfo.display).toContain('N/A (Reversed)');
    });

    it('rejects negative stage durations with N/A (Conflict)', () => {
      const corruptedRun: any = {
        ...mockRun,
        steps: [
          {
            stage_name: 'INTAKE_COMPLETED',
            step_order: 1,
            duration_ms: -50,
          },
        ],
      };

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          isOpen: true,
          run: corruptedRun,
        },
        global: {
          plugins: [router],
        },
      });

      expect((wrapper.vm as any).durationSummary.text).toBe('N/A (Conflict)');
    });
  });
});
