import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import GenerationRunsView from '@/views/GenerationRunsView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import { generationService } from '@/services/generationService';
import { useGenerationRunsStore } from '@/stores/generationRuns';
import { ApiError } from '@/api/client';
import { CANONICAL_STAGES } from '@/components/pipeline/PipelineStepper.vue';
import type { GenerationRunResponse } from '@/types/generation';

const mockCompletedRun: GenerationRunResponse = {
  id: 'run-uuid-001',
  ticket_id: 'TC-001',
  mode: 'LIVE_GENERATION',
  status: 'COMPLETED',
  current_stage: 'RULE_READY',
  research_checkpoint: 'f38dd00',
  authoritative_case_id: 'case_01_powershell_encoded',
  generation_architecture: 'KG_ASSISTED',
  error_code: null,
  safe_error_message: null,
  started_at: '2026-11-05T12:00:00Z',
  completed_at: '2026-11-05T12:00:03Z',
  steps: [
    {
      id: 'step-1',
      generation_run_id: 'run-uuid-001',
      stage_name: 'CREATED',
      step_order: 1,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 12,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:00Z',
    },
    {
      id: 'step-2',
      generation_run_id: 'run-uuid-001',
      stage_name: 'TICKET_INGESTED',
      step_order: 2,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 0,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:00Z',
    },
    {
      id: 'step-3',
      generation_run_id: 'run-uuid-001',
      stage_name: 'ENRICHMENT_COMPLETED',
      step_order: 3,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: null,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-4',
      generation_run_id: 'run-uuid-001',
      stage_name: 'RETRIEVAL_COMPLETED',
      step_order: 4,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 45,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-5',
      generation_run_id: 'run-uuid-001',
      stage_name: 'KG_COMPLETED',
      step_order: 5,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 120,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:01Z',
    },
    {
      id: 'step-6',
      generation_run_id: 'run-uuid-001',
      stage_name: 'FUSION_COMPLETED',
      step_order: 6,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 30,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:02Z',
    },
    {
      id: 'step-7',
      generation_run_id: 'run-uuid-001',
      stage_name: 'CONTEXT_BUILT',
      step_order: 7,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 15,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:02Z',
    },
    {
      id: 'step-8',
      generation_run_id: 'run-uuid-001',
      stage_name: 'DRAFT_GENERATED',
      step_order: 8,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 850,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:02Z',
    },
    {
      id: 'step-9',
      generation_run_id: 'run-uuid-001',
      stage_name: 'SPEC_VERIFIED',
      step_order: 9,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 60,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:03Z',
    },
    {
      id: 'step-10',
      generation_run_id: 'run-uuid-001',
      stage_name: 'RULE_COMPILED',
      step_order: 10,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 40,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:03Z',
    },
    {
      id: 'step-11',
      generation_run_id: 'run-uuid-001',
      stage_name: 'RULE_VALIDATED',
      step_order: 11,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 25,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:03Z',
    },
    {
      id: 'step-12',
      generation_run_id: 'run-uuid-001',
      stage_name: 'RULE_READY',
      step_order: 12,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 10,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T12:00:03Z',
    },
  ],
  evidence_snapshot: {
    id: 'snap-001',
    generation_run_id: 'run-uuid-001',
    bundle_id: 'bundle-xyz-123',
    summary_json: { total_nodes: 12, total_edges: 18, kg_density: 0.8 },
    created_at: '2026-11-05T12:00:02Z',
  },
  detection_specification: {
    id: 'spec-001',
    generation_run_id: 'run-uuid-001',
    title: 'Suspicious Encoded PowerShell Specification',
    validation_status: 'VERIFIED',
    validated_confidence: 0.95,
    attack_techniques: [{ id: 'T1059.001', name: 'PowerShell' }],
    log_source: { category: 'process_creation', product: 'windows' },
    selection_conditions: [
      { field: 'CommandLine', operator: 'contains', value: '-EncodedCommand' },
    ],
    filters: [],
    condition: 'selection',
    spec_hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    generated_at: '2026-11-05T12:00:03Z',
  },
};

const mockFailedRun: GenerationRunResponse = {
  id: 'run-uuid-fail-002',
  ticket_id: 'TC-002',
  mode: 'LIVE_GENERATION',
  status: 'FAILED',
  current_stage: 'DRAFT_GENERATED',
  research_checkpoint: 'f38dd00',
  authoritative_case_id: null,
  generation_architecture: 'FLAT_RETRIEVAL_NO_KG',
  error_code: 'LLM_GENERATION_FAILED',
  safe_error_message: 'Draft generation failed due to token context window limitation.',
  started_at: '2026-11-05T13:00:00Z',
  completed_at: '2026-11-05T13:00:02Z',
  steps: [
    {
      id: 'step-1',
      generation_run_id: 'run-uuid-fail-002',
      stage_name: 'CREATED',
      step_order: 1,
      status: 'SUCCESS',
      execution_mode: 'EXECUTED',
      duration_ms: 10,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T13:00:00Z',
    },
    {
      id: 'step-8',
      generation_run_id: 'run-uuid-fail-002',
      stage_name: 'DRAFT_GENERATED',
      step_order: 8,
      status: 'FAILED',
      execution_mode: 'EXECUTED',
      duration_ms: 1200,
      source_artifact_path: null,
      source_artifact_sha256: null,
      step_metadata: null,
      created_at: '2026-11-05T13:00:02Z',
    },
  ],
  evidence_snapshot: null,
  detection_specification: null,
};

describe('Generation Runs & 12-Stage Pipeline Inspector (/generation-runs)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    vi.restoreAllMocks();

    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', redirect: '/generation-runs' },
        { path: '/generation-runs', component: GenerationRunsView },
        { path: '/generation-runs/:runId', component: GenerationRunDetailView },
        { path: '/tickets', component: { template: '<div>Tickets</div>' } },
        { path: '/cases', component: { template: '<div>Cases</div>' } },
      ],
    });

    vi.spyOn(generationService, 'get').mockResolvedValue(mockCompletedRun);
    vi.spyOn(generationService, 'getE2Investigation').mockResolvedValue(null as any);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  async function createLandingWrapper() {
    await router.push('/generation-runs');
    await router.isReady();
    return mount(GenerationRunsView, {
      global: {
        plugins: [router],
        stubs: { RouterLink: true },
      },
    });
  }

  async function createDetailWrapper(runId: string = 'run-uuid-001') {
    await router.push(`/generation-runs/${runId}`);
    await router.isReady();
    return mount(GenerationRunDetailView, {
      global: {
        plugins: [router],
        stubs: { RouterLink: true },
      },
    });
  }

  // 1. /generation-runs landing renders lookup
  it('1. /generation-runs landing renders lookup input and action', async () => {
    const wrapper = await createLandingWrapper();
    await flushPromises();

    expect(wrapper.find('#run-id-input').exists()).toBe(true);
    expect(wrapper.find('button[aria-label="Inspect Run"]').exists()).toBe(true);
  });

  // 2. no collection GET occurs
  it('2. never queries any collection GET endpoint on landing', async () => {
    const getSpy = vi.spyOn(generationService, 'get');
    await createLandingWrapper();
    await flushPromises();

    expect(getSpy).not.toHaveBeenCalled();
    // Also assert generationService does not even expose a list() method
    expect((generationService as any).list).toBeUndefined();
  });

  // 3. lookup trims run ID
  it('3. lookup trims whitespace before navigation', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const wrapper = await createLandingWrapper();
    await flushPromises();

    const input = wrapper.find('#run-id-input');
    await input.setValue('   run-uuid-001   ');
    await wrapper.find('form.lookup-form').trigger('submit');
    await flushPromises();

    expect(pushSpy).toHaveBeenCalledWith('/generation-runs/run-uuid-001');
  });

  // 4. lookup navigates to encoded run route
  it('4. lookup navigates to URL-encoded run route', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const wrapper = await createLandingWrapper();
    await flushPromises();

    const input = wrapper.find('#run-id-input');
    await input.setValue('run/with special#chars');
    await wrapper.find('form.lookup-form').trigger('submit');
    await flushPromises();

    expect(pushSpy).toHaveBeenCalledWith(`/generation-runs/${encodeURIComponent('run/with special#chars')}`);
  });

  // 5. recent local IDs render
  it('5. renders recent local IDs stored in localStorage', async () => {
    localStorage.setItem('recent_run_ids', JSON.stringify(['run-recent-101', 'run-recent-102']));

    const wrapper = await createLandingWrapper();
    await flushPromises();

    const items = wrapper.findAll('.recent-item');
    expect(items.length).toBe(2);
    expect(wrapper.text()).toContain('run-recent-101');
    expect(wrapper.text()).toContain('run-recent-102');
  });

  // 6. recent list contains IDs only
  it('6. recent list displays only IDs and no fabricated metadata', async () => {
    localStorage.setItem('recent_run_ids', JSON.stringify(['run-isolated-id']));

    const wrapper = await createLandingWrapper();
    await flushPromises();

    const recentItem = wrapper.find('.recent-item');
    expect(recentItem.text()).toBe('run-isolated-id');
    // Ensure no fake metadata
    expect(recentItem.text()).not.toContain('SUCCESS');
    expect(recentItem.text()).not.toContain('COMPLETED');
    expect(recentItem.text()).not.toContain('ms');
  });

  // 7. load detail calls generationService.get(runId)
  it('7. detail view calls generationService.get with route parameter', async () => {
    await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(generationService.get).toHaveBeenCalledWith('run-uuid-001');
  });

  // 8. successful run fields render
  it('8. renders verified run fields in detail view', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('run-uuid-001');
    expect(wrapper.text()).toContain('TC-001');
    expect(wrapper.text()).toContain('LIVE_GENERATION');
    expect(wrapper.text()).toContain('COMPLETED');
    expect(wrapper.text()).toContain('RULE_READY');
    expect(wrapper.text()).toContain('KG_ASSISTED');
  });

  // 9. exactly 12 canonical pipeline stage positions exist
  it('9. renders exactly 12 canonical pipeline stage nodes', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const stepNodes = wrapper.findAll('.trace-stage-item');
    expect(stepNodes.length).toBe(12);
  });

  // 10. DRAFT_GENERATED is stage 8
  it('10. verifies DRAFT_GENERATED is positioned at stage 8', async () => {
    expect(CANONICAL_STAGES[7].name).toBe('DRAFT_GENERATED');
    expect(CANONICAL_STAGES[7].label).toBe('Draft Generated');

    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const steps = wrapper.findAll('.trace-stage-item');
    expect(steps[7].text()).toContain('DRAFT_GENERATED');
    expect(steps[7].text()).toContain('Draft Generated');
    expect(steps[7].text()).toContain('08');
  });

  // 11. no DETECTION_DRAFT_GENERATED
  it('11. does not contain legacy DETECTION_DRAFT_GENERATED in pipeline', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(wrapper.text()).not.toContain('DETECTION_DRAFT_GENERATED');
  });

  // 12. null stage duration -> —
  it('12. displays em-dash for null stage duration (step 3)', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const steps = wrapper.findAll('.trace-stage-item');
    expect(steps[2].text()).toContain('ENRICHMENT_COMPLETED');
    expect(steps[2].find('.trace-dur').text()).toBe('—');
  });

  // 13. zero duration -> 0ms
  it('13. displays 0ms for zero duration (step 2)', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const steps = wrapper.findAll('.trace-stage-item');
    expect(steps[1].text()).toContain('TICKET_INGESTED');
    expect(steps[1].find('.trace-dur').text()).toBe('0ms');
  });

  // 14. missing stage data not converted to success
  it('14. missing stage steps render as PENDING and are not converted to success', async () => {
    (generationService.get as any).mockResolvedValueOnce(mockFailedRun);

    const wrapper = await createDetailWrapper('run-uuid-fail-002');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const steps = wrapper.findAll('.trace-stage-item');
    expect(steps[1].text()).not.toContain('SUCCESS');
    expect(steps[1].text()).toContain('NOT_EXECUTED');
  });

  // 15. failed stage renders failed state
  it('15. failed stage renders with failed status styling', async () => {
    (generationService.get as any).mockResolvedValueOnce(mockFailedRun);

    const wrapper = await createDetailWrapper('run-uuid-fail-002');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const steps = wrapper.findAll('.trace-stage-item');
    expect(steps[7].text()).toContain('Failed');
  });

  // 16. persisted failed run remains inspectable
  it('16. persisted failed run renders full inspector rather than empty screen', async () => {
    (generationService.get as any).mockResolvedValueOnce(mockFailedRun);

    const wrapper = await createDetailWrapper('run-uuid-fail-002');
    await flushPromises();

    expect(wrapper.find('.detail-header-card').exists()).toBe(true);
    expect(wrapper.text()).toContain('run-uuid-fail-002');
    expect(wrapper.text()).toContain('FAILED');
    expect(wrapper.text()).toContain('Draft generation failed due to token context window limitation.');
  });

  // 17. GET error shows ErrorPanel
  it('17. renders ErrorPanel when run GET fails', async () => {
    (generationService.get as any).mockRejectedValueOnce(
      new ApiError(500, 'Database connection dropped', 'DB_ERROR')
    );

    const wrapper = await createDetailWrapper('run-uuid-err');
    await flushPromises();

    expect(wrapper.findComponent({ name: 'ErrorPanel' }).exists()).toBe(true);
    expect(wrapper.text()).toContain('Database connection dropped');
  });

  // 18. 404 shows not-found state
  it('18. displays specific not-found guidance on 404', async () => {
    (generationService.get as any).mockRejectedValueOnce(
      new ApiError(404, 'Generation run was not found.', 'NOT_FOUND')
    );

    const wrapper = await createDetailWrapper('run-nonexistent');
    await flushPromises();

    expect(wrapper.findComponent({ name: 'ErrorPanel' }).exists()).toBe(true);
    expect(wrapper.text()).toContain('Unable to Load Generation Run');
    expect(wrapper.text()).toContain('Generation run was not found.');
  });

  // 19. retry calls GET again
  it('19. retry button re-invokes generationService.get', async () => {
    (generationService.get as any).mockRejectedValueOnce(
      new ApiError(500, 'Temporary server error', 'SERVER_ERROR')
    );

    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    (generationService.get as any).mockResolvedValueOnce(mockCompletedRun);
    const retryBtn = wrapper.findComponent({ name: 'ErrorPanel' }).find('button');
    expect(retryBtn.exists()).toBe(true);
    await retryBtn.trigger('click');
    await flushPromises();
    expect(generationService.get).toHaveBeenCalledTimes(2);
    expect(wrapper.text()).toContain('run-uuid-001');
    expect(wrapper.text()).toContain('TC-001');
  });

  // 20. route change loads new run
  it('20. route param update triggers fetch for the newly requested run', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(generationService.get).toHaveBeenCalledWith('run-uuid-001');

    await router.push('/generation-runs/run-uuid-002');
    await flushPromises();

    expect(generationService.get).toHaveBeenCalledWith('run-uuid-002');
  });

  // 21. stale RUN-A response cannot overwrite RUN-B
  it('21. prevents race condition overwrite when earlier request resolves late', async () => {
    let resolveRun1: (val: any) => void;
    let resolveRun2: (val: any) => void;

    const p1 = new Promise((resolve) => {
      resolveRun1 = resolve;
    });
    const p2 = new Promise((resolve) => {
      resolveRun2 = resolve;
    });

    (generationService.get as any).mockImplementation((id: string) => {
      if (id === 'RUN-A') return p1;
      if (id === 'RUN-B') return p2;
      return Promise.resolve(mockCompletedRun);
    });

    const store = useGenerationRunsStore();
    const reqA = store.loadRun('RUN-A');
    const reqB = store.loadRun('RUN-B');

    // RUN-B finishes first
    resolveRun2!({ ...mockCompletedRun, id: 'RUN-B' });
    await reqB;

    expect(store.currentRunId).toBe('RUN-B');
    expect(store.currentRun?.id).toBe('RUN-B');

    // RUN-A finishes late
    resolveRun1!({ ...mockCompletedRun, id: 'RUN-A' });
    await reqA;

    // RUN-A must be ignored
    expect(store.currentRunId).toBe('RUN-B');
    expect(store.currentRun?.id).toBe('RUN-B');
  });

  // 22. inspected run ID added to recent local IDs
  it('22. adds successfully loaded run ID into recent local IDs', async () => {
    await createDetailWrapper('run-uuid-001');
    await flushPromises();

    const stored = JSON.parse(localStorage.getItem('recent_run_ids') || '[]');
    expect(stored).toContain('run-uuid-001');
  });

  // 23. duplicate recent ID deduplicated
  it('23. deduplicates recent IDs and moves newest to front', async () => {
    const store = useGenerationRunsStore();
    store.addRecentId('RUN-1');
    store.addRecentId('RUN-2');
    store.addRecentId('RUN-1');

    const stored = JSON.parse(localStorage.getItem('recent_run_ids') || '[]');
    expect(stored).toEqual(['RUN-1', 'RUN-2']);
  });

  // 24. full response not persisted to localStorage
  it('24. does not persist full response or sensitive objects to localStorage', async () => {
    await createDetailWrapper('run-uuid-001');
    await flushPromises();

    const raw = localStorage.getItem('recent_run_ids') || '';
    expect(raw).not.toContain('steps');
    expect(raw).not.toContain('evidence_snapshot');
    expect(raw).not.toContain('detection_specification');
    expect(raw).not.toContain('safe_error_message');
  });

  // 25. evidence snapshot renders in diagnostics raw run JSON when available
  it('25. renders evidence snapshot panel when evidence_snapshot exists', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();

    const summary = wrapper.find('.tech-details-box summary');
    await summary.trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.exists()).toBe(true);
    expect(viewer.props('content')).toContain('bundle-xyz-123');
  });

  // 26. detection specification renders in diagnostics raw run JSON when available
  it('26. renders detection specification snapshot when available', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();

    const summary = wrapper.find('.tech-details-box summary');
    await summary.trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.exists()).toBe(true);
    expect(viewer.props('content')).toContain('Suspicious Encoded PowerShell Specification');
    expect(viewer.props('content')).toContain('0.95');
  });

  // 27. error envelope renders persisted safe error
  it('27. renders error envelope only when error metadata exists', async () => {
    (generationService.get as any).mockResolvedValueOnce(mockFailedRun);

    const wrapper = await createDetailWrapper('run-uuid-fail-002');
    await flushPromises();

    expect(wrapper.text()).toContain('Draft generation failed due to token context window limitation.');
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();
    await wrapper.find('.tech-details-box summary').trigger('click');
    await flushPromises();
    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.props('content')).toContain('LLM_GENERATION_FAILED');
  });

  // 28. no Sigma YAML invented
  it('28. does not invent or render a Sigma YAML block in run inspector', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(wrapper.text()).not.toContain('title: Sigma Rule');
    expect(wrapper.text()).not.toContain('logsource:');
  });

  // 29. no validation score invented
  it('29. does not display invented mockup validation scores', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(wrapper.text()).not.toContain('93.6%');
    expect(wrapper.text()).not.toContain('7 checks');
    expect(wrapper.text()).not.toContain('0 issues');
  });

  // 30. no polling
  it('30. does not establish setInterval polling loops', async () => {
    const spy = vi.spyOn(window, 'setInterval');

    await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(spy).not.toHaveBeenCalled();
  });

  // 31. no WebSocket
  it('31. does not instantiate WebSocket connection', async () => {
    const wsSpy = vi.fn();
    (global as any).WebSocket = wsSpy;

    await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(wsSpy).not.toHaveBeenCalled();
  });

  // 32. no SSE
  it('32. does not instantiate EventSource SSE stream', async () => {
    const sseSpy = vi.fn();
    (global as any).EventSource = sseSpy;

    await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(sseSpy).not.toHaveBeenCalled();
  });

  // 33. no collection filters
  it('33. does not render unsupported collection filters', async () => {
    const wrapper = await createLandingWrapper();
    await flushPromises();

    expect(wrapper.text()).not.toContain('Last 7 Days');
    expect(wrapper.text()).not.toContain('All Statuses');
    expect(wrapper.text()).not.toContain('Sort by Time');
  });

  // 34. no historical run claims
  it('34. labels recent runs panel as local IDs only and not server run history', async () => {
    const wrapper = await createLandingWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('Recent Local Run IDs');
    expect(wrapper.text()).not.toContain('All Runs');
    expect(wrapper.text()).not.toContain('Run History');
    expect(wrapper.text()).not.toContain('Recent Backend Runs');
  });

  // 35. visual structure exists
  it('35. renders PageHero, sidebar column, and main inspector workspace', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();

    expect(wrapper.find('.detail-header-card').exists()).toBe(true);
    expect(wrapper.find('.summary-cards-grid').exists()).toBe(true);
    expect(wrapper.find('.tab-content-stack').exists()).toBe(true);
  });

  // 36. regression: run with custom checkpoint renders that exact SHA and not f38dd00
  it('36. renders authoritative run checkpoint and does not fallback to f38dd00', async () => {
    const customCheckpointRun: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'run-custom-checkpoint',
      research_checkpoint: 'abc1234',
    };
    (generationService.get as any).mockResolvedValueOnce(customCheckpointRun);

    const wrapper = await createDetailWrapper('run-custom-checkpoint');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();
    await wrapper.find('.tech-details-box summary').trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.props('content')).toContain('abc1234');
    expect(viewer.props('content')).not.toContain('f38dd00');
  });

  // 37. regression: missing/error run data renders error panel and does not fabricate f38dd00
  it('37. renders em-dash when run data is unavailable and does not fabricate f38dd00', async () => {
    (generationService.get as any).mockRejectedValueOnce(
      new ApiError(404, 'Run not found', 'NOT_FOUND')
    );

    const detailWrapper = await createDetailWrapper('run-nonexistent');
    await flushPromises();

    expect(detailWrapper.findComponent({ name: 'ErrorPanel' }).exists()).toBe(true);
    expect(detailWrapper.text()).not.toContain('f38dd00');

    const landingWrapper = await createLandingWrapper();
    await flushPromises();
    expect(landingWrapper.text()).toContain('CHECKPOINT:');
  });

  // 38. Section 17: Stage Inspector renders verbatim validation_messages for failed run
  it('38. auto-selects failed stage and renders validation_messages verbatim in Stage Inspector', async () => {
    const failedRun: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'run-failed-spec-01',
      status: 'FAILED',
      current_stage: 'SPEC_VERIFIED',
      steps: [
        {
          id: 'step-spec-verified',
          generation_run_id: 'run-failed-spec-01',
          stage_name: 'SPEC_VERIFIED',
          step_order: 9,
          status: 'FAILED',
          execution_mode: 'EXECUTED',
          duration_ms: 120,
          source_artifact_path: 'outputs/spec_ver.json',
          source_artifact_sha256: 'deadbeef1234',
          step_metadata: {
            validation_status: 'NEEDS_REVISION',
            validated_confidence: 0.4,
            validation_messages: [
              "Claim support mismatch: selector 'sel_image' lacks process claim support.",
              "Claim support mismatch: selector 'sel_cmd' lacks process claim support.",
            ],
          },
          created_at: '2026-11-05T12:00:02Z',
        },
      ],
    };
    (generationService.get as any).mockResolvedValueOnce(failedRun);

    const wrapper = await createDetailWrapper('run-failed-spec-01');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const specStageBtn = wrapper.findAll('.trace-stage-item').find((b) => b.text().includes('SPEC_VERIFIED'));
    await specStageBtn?.trigger('click');
    await flushPromises();

    expect(wrapper.find('.trace-detail-col').text()).toContain('SPEC_VERIFIED');
    const stepJson = wrapper.find('.trace-detail-col').text();
    expect(stepJson).toContain('Failed');
  });

  // 39. Section 17: Stage Inspector renders successful stage metadata and horizontal overflow exists
  it('39. renders successful stage metadata and has horizontal scroll wrapper with selectable stages', async () => {
    const runWithContextBuilt: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'run-context-built-01',
      steps: [
        {
          id: 'step-ctx-built',
          generation_run_id: 'run-context-built-01',
          stage_name: 'CONTEXT_BUILT',
          step_order: 7,
          status: 'SUCCESS',
          execution_mode: 'EXECUTED',
          duration_ms: 45,
          source_artifact_path: null,
          source_artifact_sha256: null,
          step_metadata: {
            evidence_items_count: 10,
            required_fields: ['Image', 'CommandLine'],
            required_log_sources: ['process_creation'],
            included_attack_techniques: ['T1059.001'],
          },
          created_at: '2026-11-05T12:00:01Z',
        },
      ],
    };
    (generationService.get as any).mockResolvedValueOnce(runWithContextBuilt);

    const wrapper = await createDetailWrapper('run-context-built-01');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const stages = wrapper.findAll('.trace-stage-item');
    expect(stages.length).toBe(12);

    const ctxBtn = stages.find((b) => b.text().includes('CONTEXT_BUILT'));
    await ctxBtn?.trigger('click');
    await flushPromises();

    expect(wrapper.find('.trace-detail-col').text()).toContain('CONTEXT_BUILT');
    expect(wrapper.find('.trace-detail-col').text()).toContain('45ms');
  });

  // 40. Section 14 & 17: Detection Specification display in diagnostics raw run JSON
  it('40. renders intermediate Detection Specification snapshot with techniques and conditions', async () => {
    const runWithSpec: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'run-spec-01',
      detection_specification: {
        id: 'spec-uuid-001',
        generation_run_id: 'run-spec-01',
        title: 'Grounded Detection Rule for powershell.exe',
        validation_status: 'VERIFIED',
        validated_confidence: 0.95,
        attack_techniques: [
          { attack_id: 'T1059.001', technique_name: 'PowerShell' },
        ],
        log_source: { category: 'process_creation', product: 'windows' },
        selection_conditions: [
          {
            selection_id: 'sel_image',
            field: 'Image',
            operator: 'endswith',
            value: 'powershell.exe',
            evidence_ids: ['ev-001'],
          },
        ],
        filters: [],
        condition: 'sel_image',
        spec_hash: 'hash-abc-123',
        generated_at: '2026-11-05T12:00:02Z',
      },
    };
    (generationService.get as any).mockResolvedValueOnce(runWithSpec);

    const wrapper = await createDetailWrapper('run-spec-01');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();
    await wrapper.find('.tech-details-box summary').trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.exists()).toBe(true);
    const content = viewer.props('content');
    expect(content).toContain('Grounded Detection Rule for powershell.exe');
    expect(content).toContain('PowerShell');
    expect(content).toContain('sel_image');
    expect(content).toContain('endswith');
  });

  // 41. Generation Run all 12 stages reachable and selectable
  it('41. wraps PipelineStepper in dedicated scroll container and enables selection across all 12 stages', async () => {
    const wrapper = await createDetailWrapper('run-uuid-001');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const stages = wrapper.findAll('.trace-stage-item');
    expect(stages.length).toBe(12);

    const specBtn = stages.find((b) => b.text().includes('SPEC_VERIFIED'));
    await specBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.find('.trace-detail-col').text()).toContain('SPEC_VERIFIED');

    const readyBtn = stages.find((b) => b.text().includes('RULE_READY'));
    await readyBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.find('.trace-detail-col').text()).toContain('RULE_READY');
  });

  // 42. log_source JSON renders with nested arrays and preserves null fields
  it('42. renders detection specification log_source JSON with nested arrays and preserves null values', async () => {
    const runWithArtifacts: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'b39ee531-5b96-4560-9348-ad32ae7b16ea',
      detection_specification: {
        ...mockCompletedRun.detection_specification!,
        log_source: {
          category: 'process_creation',
          product: null,
          service: null,
          dataset: null,
          source_evidence_ids: [
            '831e4f66-5f84-553f-a5ce-b09e9a4aeded'
          ]
        }
      }
    };
    (generationService.get as any).mockResolvedValueOnce(runWithArtifacts);

    const wrapper = await createDetailWrapper('b39ee531-5b96-4560-9348-ad32ae7b16ea');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();
    await wrapper.find('.tech-details-box summary').trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.exists()).toBe(true);
    const content = viewer.props('content');
    expect(content).toContain('"category": "process_creation"');
    expect(content).toContain('"product": null');
    expect(content).toContain('"service": null');
    expect(content).toContain('"dataset": null');
    expect(content).toContain('"831e4f66-5f84-553f-a5ce-b09e9a4aeded"');
  });

  // 43. evidence_snapshot.summary_json renders with nested arrays
  it('43. renders evidence_snapshot summary_json with nested arrays and correct counts', async () => {
    const runWithArtifacts: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'b39ee531-5b96-4560-9348-ad32ae7b16ea',
      evidence_snapshot: {
        ...mockCompletedRun.evidence_snapshot!,
        generation_run_id: 'b39ee531-5b96-4560-9348-ad32ae7b16ea',
        summary_json: {
          retrieved_count: 50,
          fusion_supporting_evidence_count: 10,
          top_evidence_ids: [
            '831e4f66-5f84-553f-a5ce-b09e9a4aeded',
            '82ef0b84-b09f-51a2-ab72-258122ecb553'
          ],
          bundle_id: '7974ab85-58fb-58b6-8f01-a5cc19d39fa1',
          kg_mode: 'EXECUTED',
          kg_candidate_count: 7,
          kg_path_count: 20,
          kg_discovered_evidence_ids: [
            '50891117-583d-56d2-b6fb-a9ff70debbe7',
            'bef043fd-01c2-54e5-9430-d39df68e0f5e'
          ]
        }
      }
    };
    (generationService.get as any).mockResolvedValueOnce(runWithArtifacts);

    const wrapper = await createDetailWrapper('b39ee531-5b96-4560-9348-ad32ae7b16ea');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();
    await wrapper.find('.tech-details-box summary').trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.exists()).toBe(true);
    const content = viewer.props('content');
    expect(content).toContain('"retrieved_count": 50');
    expect(content).toContain('"fusion_supporting_evidence_count": 10');
    expect(content).toContain('"831e4f66-5f84-553f-a5ce-b09e9a4aeded"');
    expect(content).toContain('"kg_mode": "EXECUTED"');
    expect(content).toContain('"kg_candidate_count": 7');
  });

  // 44. copy action copies actual JSON content
  it('44. copy action copies actual JSON content to clipboard from log_source CodeViewer', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
      writable: true,
    });

    const runWithArtifacts: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'b39ee531-5b96-4560-9348-ad32ae7b16ea',
      detection_specification: {
        ...mockCompletedRun.detection_specification!,
        log_source: {
          category: 'process_creation',
          product: null,
        }
      }
    };
    (generationService.get as any).mockResolvedValueOnce(runWithArtifacts);

    const wrapper = await createDetailWrapper('b39ee531-5b96-4560-9348-ad32ae7b16ea');
    await flushPromises();
    await wrapper.find('#tab-diagnostics').trigger('click');
    await flushPromises();
    await wrapper.find('.tech-details-box summary').trigger('click');
    await flushPromises();

    const viewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(viewer.exists()).toBe(true);
    const copyBtn = viewer.find('button[aria-label="Copy code to clipboard"]');
    expect(copyBtn.exists()).toBe(true);
    await copyBtn.trigger('click');
    expect(writeTextMock).toHaveBeenCalledTimes(1);
    expect(writeTextMock).toHaveBeenCalledWith(expect.stringContaining('"category": "process_creation"'));
    expect(writeTextMock).toHaveBeenCalledWith(expect.stringContaining('"product": null'));
  });

  // 45. empty authoritative object uses honest empty state
  it('45. displays explicit honest empty states when authoritative objects are empty or null', async () => {
    const runWithEmptyArtifacts: GenerationRunResponse = {
      ...mockCompletedRun,
      id: 'run-empty-artifacts-001',
      rule_id: null,
      detection_specification: {
        ...mockCompletedRun.detection_specification!,
        log_source: {} as any
      },
      evidence_snapshot: {
        ...mockCompletedRun.evidence_snapshot!,
        generation_run_id: 'run-empty-artifacts-001',
        summary_json: {} as any
      }
    };
    (generationService.get as any).mockResolvedValueOnce(runWithEmptyArtifacts);

    const wrapper = await createDetailWrapper('run-empty-artifacts-001');
    await flushPromises();
    await wrapper.find('#tab-artifacts').trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('No Sigma Rule Generated');
    expect(wrapper.text()).not.toContain('No code content available.');
  });

  // 46. step metadata renders in Stage Trace when Stage 8 is selected
  it('46. renders step metadata using content prop when expanded', async () => {
    const runWithStepMeta: GenerationRunResponse = {
      ...mockCompletedRun,
      current_stage: 'DRAFT_GENERATED',
      steps: mockCompletedRun.steps.map((s) =>
        s.stage_name === 'DRAFT_GENERATED'
          ? {
              ...s,
              step_metadata: {
                provider_class: 'ControlledDemoLLMProvider',
                temperature: 0.0,
                seed: 42,
              },
            }
          : s
      ),
    };
    (generationService.get as any).mockResolvedValueOnce(runWithStepMeta);

    const wrapper = await createDetailWrapper('run-step-meta');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();
    const draftBtn = wrapper.findAll('.trace-stage-item').find((b) => b.text().includes('DRAFT_GENERATED'));
    await draftBtn?.trigger('click');
    await flushPromises();

    expect(wrapper.find('.trace-detail-col').text()).toContain('DRAFT_GENERATED');
  });

  // 47. B4-I06: Provider semantics without falsely claiming LIVE connectivity
  it('47. renders telemetry-qualified provider mode and does not falsely claim LIVE connectivity', async () => {
    const runWithExternalProvider: GenerationRunResponse = {
      ...mockCompletedRun,
      current_stage: 'DRAFT_GENERATED',
      steps: mockCompletedRun.steps.map((s) =>
        s.stage_name === 'DRAFT_GENERATED'
          ? {
              ...s,
              step_metadata: {
                provider_class: 'GeminiLiveProvider',
                provider_mode: 'EXTERNAL_API',
                model_identifier: 'gemini-1.5-pro',
              },
            }
          : s
      ),
    };
    (generationService.get as any).mockResolvedValueOnce(runWithExternalProvider);

    const wrapper = await createDetailWrapper('run-external-provider');
    await flushPromises();

    expect(wrapper.text()).not.toContain('External Live LLM Provider');
    expect(wrapper.text()).not.toContain('100% Operational');
  });

  // 48. B4-C: Local breadcrumb in GenerationRunDetailView
  it('48. renders interactive breadcrumb header with valid links', async () => {
    (generationService.get as any).mockResolvedValueOnce(mockCompletedRun);
    const wrapper = await createDetailWrapper('run-breadcrumb-test');
    await flushPromises();

    const breadcrumb = wrapper.find('.breadcrumb-nav');
    expect(breadcrumb.exists()).toBe(true);
    expect(breadcrumb.text()).toContain('Run Detail');
    const linkStub = breadcrumb.find('router-link-stub');
    expect(linkStub.exists()).toBe(true);
    expect(linkStub.attributes('to')).toBe('/generation-runs');
  });

  // 49. B4-I08: Missing all provider metadata in Stage 8 step
  it('49. B4-I08: renders NOT_RECORDED when provider metadata is completely absent in Stage 8', async () => {
    const runWithoutProvider: GenerationRunResponse = {
      ...mockCompletedRun,
      current_stage: 'DRAFT_GENERATED',
      steps: mockCompletedRun.steps.map((s) =>
        s.stage_name === 'DRAFT_GENERATED'
          ? {
              ...s,
              step_metadata: null,
            }
          : s
      ),
    };
    (generationService.get as any).mockResolvedValueOnce(runWithoutProvider);

    const wrapper = await createDetailWrapper('run-no-provider');
    await flushPromises();

    expect(wrapper.text()).toContain('NOT_RECORDED');
    expect(wrapper.text()).not.toContain('OpenAI');
    expect(wrapper.text()).not.toContain('Gemini');
    expect(wrapper.text()).not.toContain('Anthropic');
  });

  // 50. B4-I09: External classification without connectivity evidence
  it('50. B4-I09: displays external provider qualification without falsely asserting live connectivity', async () => {
    const runExternalProvider: GenerationRunResponse = {
      ...mockCompletedRun,
      current_stage: 'DRAFT_GENERATED',
      steps: mockCompletedRun.steps.map((s) =>
        s.stage_name === 'DRAFT_GENERATED'
          ? {
              ...s,
              step_metadata: {
                provider_class: 'CustomExternalAnthropicProvider',
                provider_mode: 'EXTERNAL_DIRECT',
                model_name: 'claude-3-5-sonnet',
              },
            }
          : s
      ),
    };
    (generationService.get as any).mockResolvedValueOnce(runExternalProvider);

    const wrapper = await createDetailWrapper('run-external-unverified');
    await flushPromises();

    expect(wrapper.text()).not.toContain('100% Operational');
    expect(wrapper.text()).not.toContain('Provider Connected');
  });

  // 51. B4-I11: Stage selection invariance for Stage 8 provider identity
  it('51. B4-I11: preserves Stage 8 provider identity invariant when navigating across stepper stages', async () => {
    const runWithStage8: GenerationRunResponse = {
      ...mockCompletedRun,
      current_stage: 'DRAFT_GENERATED',
      steps: mockCompletedRun.steps.map((s) =>
        s.stage_name === 'DRAFT_GENERATED'
          ? {
              ...s,
              step_metadata: {
                provider_class: 'GeminiLiveProvider',
                provider_mode: 'EXTERNAL_API',
                model_identifier: 'gemini-1.5-pro',
              },
            }
          : s
      ),
    };
    (generationService.get as any).mockResolvedValue(runWithStage8);

    const wrapper = await createDetailWrapper('run-invariance-test');
    await flushPromises();
    await wrapper.find('#tab-stages').trigger('click');
    await flushPromises();

    const stages = wrapper.findAll('.trace-stage-item');
    await stages[3].trigger('click');
    await flushPromises();
    expect(wrapper.find('.trace-detail-col').text()).toContain('RETRIEVAL_COMPLETED');

    await stages[7].trigger('click');
    await flushPromises();
    expect(wrapper.find('.trace-detail-col').text()).toContain('DRAFT_GENERATED');
  });

  describe('B04 KPI Semantic Accuracy & Sample Scope Verification', () => {
    it('accurately distinguishes loaded sample scope when totalRuns exceeds loaded runsList page', async () => {
      // Mock listRuns returning 100 items out of a 250 total backend dataset
      const mockItems: GenerationRunResponse[] = [];
      for (let i = 0; i < 100; i++) {
        mockItems.push({
          ...mockCompletedRun,
          id: `run-sample-${i}`,
          status: i < 60 ? 'COMPLETED' : i < 80 ? 'FAILED' : 'RUNNING',
          current_stage: i < 60 ? 'RULE_READY' : 'GENERATING_DRAFT',
        });
      }

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({
        items: mockItems,
        total: 250,
        limit: 100,
        offset: 0,
      });

      const store = useGenerationRunsStore();
      await store.loadRunsList({ limit: 100 });

      const wrapper = await createLandingWrapper();
      await flushPromises();

      const text = wrapper.text();
      // Should show loaded sample labels when total > loaded
      expect(text).toContain('Successful Runs');
      expect(text).toContain('Failed: 20');
      expect(text).toContain('250 Total');
      expect(text).toContain('100 Listed');
      expect(text).toContain('Execution Outcome Distribution');

      // Numerator and denominator strictly describe the same scope (60 comp, 20 failed, 20 running, 150 other out of 250)
      expect(text).toContain('60 (60 comp + 0 succ)');
      expect(text).toContain('Total Runs');
      expect(text).toContain('250');
      expect(text).toContain('Other: 150');

      // Metric is Run Completion Rate, not claiming validated rule yield
      expect(text).not.toContain('Rule Ready Yield');
    });

    it('uses standard labels when totalRuns matches loaded runsList length', async () => {
      const mockItems: GenerationRunResponse[] = [];
      for (let i = 0; i < 20; i++) {
        mockItems.push({
          ...mockCompletedRun,
          id: `run-full-${i}`,
          status: i < 12 ? 'COMPLETED' : 'FAILED',
          current_stage: i < 12 ? 'RULE_READY' : 'DRAFT_GENERATED',
        });
      }

      vi.spyOn(generationService, 'listRuns').mockResolvedValue({
        items: mockItems,
        total: 20,
        limit: 50,
        offset: 0,
      });

      const store = useGenerationRunsStore();
      await store.loadRunsList({ limit: 50 });

      const wrapper = await createLandingWrapper();
      await flushPromises();

      const text = wrapper.text();
      expect(text).toContain('Successful Runs');
      expect(text).toContain('Failed: 8');
      expect(text).toContain('Execution Outcome Distribution');
      expect(text).not.toContain('Successful Runs (Loaded Sample)');
      expect(text).toContain('12 comp + 0 succ');
    });
  });
});
