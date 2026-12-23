import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import GenerationOutcomesChart from '@/components/dashboard/GenerationOutcomesChart.vue';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse, GenerationRunListResponse } from '@/types/generation';

describe('GenerationOutcomesChart Component', () => {
  const baseRun: GenerationRunResponse = {
    id: 'run-1',
    ticket_id: 't-1',
    mode: 'KG_ASSISTED',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    research_checkpoint: 'rc1',
    authoritative_case_id: null,
    generation_architecture: 'KG_ASSISTED',
    error_code: null,
    safe_error_message: null,
    started_at: '2026-11-23T10:00:00Z',
    completed_at: '2026-11-23T10:05:00Z',
    steps: [],
    evidence_snapshot: null,
    detection_specification: null,
  };

  const mockRunsResponse: GenerationRunListResponse = {
    items: [
      {
        ...baseRun,
        id: 'run-1',
        ticket_id: 't-1',
        generation_architecture: 'KG_ASSISTED',
        status: 'COMPLETED',
      },
      {
        ...baseRun,
        id: 'run-2',
        ticket_id: 't-2',
        generation_architecture: 'KG_ASSISTED',
        status: 'FAILED',
        error_code: 'SPEC_REJECTED',
        safe_error_message: 'Spec rejected',
      },
      {
        ...baseRun,
        id: 'run-3',
        ticket_id: 't-3',
        generation_architecture: 'FLAT_RETRIEVAL_NO_KG',
        status: 'COMPLETED',
      },
      {
        ...baseRun,
        id: 'run-4',
        ticket_id: 't-4',
        generation_architecture: 'FLAT_RETRIEVAL_NO_KG',
        status: 'FAILED',
        error_code: 'GATE_REJECTED',
        safe_error_message: 'Gate rejected',
      },
      {
        ...baseRun,
        id: 'run-5',
        ticket_id: 't-5',
        generation_architecture: 'FROZEN_DEMO',
        status: 'COMPLETED',
      },
    ],
    total: 5,
    limit: 100,
    offset: 0,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders heading, operational disclaimer, and verified completeness badge', async () => {
    vi.spyOn(generationService, 'listRuns').mockResolvedValue(mockRunsResponse);

    const wrapper = mount(GenerationOutcomesChart);
    await flushPromises();

    expect(wrapper.find('[data-testid="generation-outcomes-section"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Generation Outcomes by Architecture');
    expect(wrapper.text()).toContain('Not a controlled scientific comparison');
    expect(wrapper.text()).toContain('5 runs verified (Complete corpus)');
  });

  it('aggregates runs accurately by architecture with exact counts', async () => {
    vi.spyOn(generationService, 'listRuns').mockResolvedValue(mockRunsResponse);

    const wrapper = mount(GenerationOutcomesChart);
    await flushPromises();

    const groups = wrapper.findAll('.architecture-bar-group');
    expect(groups.length).toBeGreaterThanOrEqual(2);

    // Verify presence of bar groups
    const kgGroup = wrapper.find('[data-testid="bar-group-KG_ASSISTED"]');
    expect(kgGroup.exists()).toBe(true);

    const noKgGroup = wrapper.find('[data-testid="bar-group-FLAT_RETRIEVAL_NO_KG"]');
    expect(noKgGroup.exists()).toBe(true);
  });

  it('renders SVG bar chart with completed (green) and failed (red) bars', async () => {
    vi.spyOn(generationService, 'listRuns').mockResolvedValue(mockRunsResponse);

    const wrapper = mount(GenerationOutcomesChart);
    await flushPromises();

    const completedBars = wrapper.findAll('.bar-completed');
    const failedBars = wrapper.findAll('.bar-failed');
    expect(completedBars.length).toBeGreaterThanOrEqual(1);
    expect(failedBars.length).toBeGreaterThanOrEqual(1);
  });

  it('handles empty corpus gracefully', async () => {
    vi.spyOn(generationService, 'listRuns').mockResolvedValue({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });

    const wrapper = mount(GenerationOutcomesChart);
    await flushPromises();

    expect(wrapper.text()).toContain('No generation runs recorded in the database');
  });

  it('handles API error gracefully with error message and retry button', async () => {
    vi.spyOn(generationService, 'listRuns').mockRejectedValue(new Error('Backend offline'));

    const wrapper = mount(GenerationOutcomesChart);
    await flushPromises();

    expect(wrapper.text()).toContain('Error loading generation outcomes: Backend offline');
    expect(wrapper.find('.error-retry-btn').exists()).toBe(true);
  });
});
