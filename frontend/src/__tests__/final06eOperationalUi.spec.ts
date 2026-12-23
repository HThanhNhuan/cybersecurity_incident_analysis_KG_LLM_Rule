import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import DetectionWorkflow from '@/components/dashboard/DetectionWorkflow.vue';
import CenteredDetailModal from '@/components/common/CenteredDetailModal.vue';
import TicketInspectorDrawer from '@/components/tickets/TicketInspectorDrawer.vue';
import { generationService } from '@/services/generationService';

vi.mock('vue-router', () => ({
  useRouter: () => ({ push: vi.fn() }),
  useRoute: () => ({ query: {} }),
}));

describe('FINAL06E Operational UI Harmonization', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('renders 5 aligned workflow phases distinguishing stages 1-12 from independent Phase 5 evaluation', () => {
    const wrapper = mount(DetectionWorkflow);
    const text = wrapper.text();
    expect(text).toContain('Incident Intake');
    expect(text).toContain('Backend Stages 1–3');
    expect(text).toContain('Intelligence & Evidence');
    expect(text).toContain('Detection Proposal');
    expect(text).toContain('Verification & Sigma Rule');
    expect(text).toContain('Detection Evaluation');
    expect(text).toContain('Independent Downstream Process');
  });

  it('handles CenteredDetailModal Escape close and horizontal tab switching', async () => {
    const onClose = vi.fn();
    const onTab = vi.fn();
    const wrapper = mount(CenteredDetailModal, {
      props: {
        open: true,
        title: 'Test Modal',
        tabs: [
          { id: 'overview', label: 'Overview' },
          { id: 'logic', label: 'Detection Logic' },
        ],
        activeTab: 'overview',
      },
      attrs: {
        onClose,
        'onUpdate:activeTab': onTab,
      },
      global: {
        stubs: { Teleport: true },
      },
    });

    await wrapper.findAll('[role="tab"]')[1].trigger('click');
    expect(onTab).toHaveBeenCalledWith('logic');

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(onClose).toHaveBeenCalled();
  });

  it('fetches persisted ticket-specific runs inside TicketInspectorDrawer', async () => {
    vi.spyOn(generationService, 'listRuns').mockResolvedValue({
      items: [
        {
          id: '2ba17182-411b-4fa6-864b-bc0123930691',
          ticket_id: '469940de-89e4-5182-b9d0-cbbfdc2b8514',
          mode: 'LIVE_GENERATION',
          status: 'ABSTAINED',
          current_stage: 'DRAFT_GENERATED',
          generation_architecture: 'task03j_e2_brgdg_v1',
          started_at: '2026-12-09T10:15:14Z',
        } as never,
      ],
      total: 1,
      limit: 50,
      offset: 0,
    });

    const wrapper = mount(TicketInspectorDrawer, {
      props: {
        isOpen: true,
        ticket: {
          id: '469940de-89e4-5182-b9d0-cbbfdc2b8514',
          ticket_id: 'TKT-STARTUP',
          title: 'Startup Folder Persistence File Drop',
          severity: 'HIGH',
          status: 'ENRICHED',
          raw_content: 'raw report',
          observables: [],
          created_at: '2026-12-09T03:51:23Z',
        } as never,
      },
      global: {
        stubs: { Teleport: true },
      },
    });
    await flushPromises();

    // Switch to Pipeline Runs tab
    const tabs = wrapper.findAll('[role="tab"]');
    await tabs[3].trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('Persisted Pipeline Runs (1)');
    expect(wrapper.text()).toContain('2ba17182-411b-4fa6-864b-bc0123930691');
    expect(wrapper.text()).toContain('Live Generation');
    expect(wrapper.text()).toContain('ABSTAINED');
  });
});
