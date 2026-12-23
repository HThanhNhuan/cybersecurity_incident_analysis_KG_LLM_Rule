import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';
import AuthoritativeCasesView from '@/views/AuthoritativeCasesView.vue';
import { caseService } from '@/services/caseService';
import { useCasesStore } from '@/stores/cases';
import { ApiError } from '@/api/client';
import type {
  AuthoritativeCaseSummary,
  AuthoritativeCaseDetail,
  OpenFrozenCaseResponse,
} from '@/types/cases';

const mockCaseSummary1: AuthoritativeCaseSummary = {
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
};

const mockCaseSummary2: AuthoritativeCaseSummary = {
  case_id: 'case_02_scheduled_task',
  ticket_id: 'TICKET-LLM-002',
  title: 'Scheduled Task Creation via Schtasks',
  severity: 'HIGH',
  logical_rule_id: 'LR-WIN-SCH-001',
  research_checkpoint: 'f38dd00',
  generation_run_id: null,
  rule_id: null,
  generation_architecture: 'FROZEN_DEMO',
  replay_status: 'PASS',
  evaluation_status: 'EVALUATED',
  cti_sources: ['MITRE ATT&CK T1053.005'],
};

const mockCaseDetail1: AuthoritativeCaseDetail = {
  case_id: 'case_01_powershell_encoded',
  ticket_id: 'TICKET-LLM-001',
  logical_rule_id: 'LR-WIN-PS-001',
  title: 'Suspicious Encoded PowerShell Execution',
  severity: 'HIGH',
  threat_behavior: 'Adversary executes obfuscated base64 encoded command string via powershell.exe -EncodedCommand.',
  cti_sources: ['MITRE ATT&CK T1059.001', 'Sigma HQ Rule win_powershell_encoded.yml'],
  research_checkpoint: 'f38dd00',
  generation_architecture: 'FROZEN_DEMO',
  generation_run_id: null,
  rule_id: null,
  replay_status: 'NO_MATCH',
  evaluation_status: 'EVALUATED',
  known_scientific_limitations: [
    'Telemetry evaluation executed against synthetic evtx fixture (telemetry_case_01.json).',
    'Does not validate against live EDR streaming agents.',
  ],
};

const mockCaseDetail2: AuthoritativeCaseDetail = {
  case_id: 'case_02_scheduled_task',
  ticket_id: 'TICKET-LLM-002',
  logical_rule_id: 'LR-WIN-SCH-001',
  title: 'Scheduled Task Creation via Schtasks',
  severity: 'HIGH',
  threat_behavior: 'Adversary schedules a persistent task using schtasks.exe with elevated privileges.',
  cti_sources: ['MITRE ATT&CK T1053.005'],
  research_checkpoint: 'f38dd00',
  generation_architecture: 'FROZEN_DEMO',
  generation_run_id: null,
  rule_id: null,
  replay_status: 'PASS',
  evaluation_status: 'EVALUATED',
  known_scientific_limitations: [
    'Controlled benchmark fixture evaluated with replay engine RULE-4.',
  ],
};

const mockOpenResponse: OpenFrozenCaseResponse = {
  case_id: 'case_01_powershell_encoded',
  generation_run: {
    id: 'run-uuid-auth-001',
    ticket_id: 'TICKET-LLM-001',
    mode: 'FROZEN_PROJECTION',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    research_checkpoint: 'f38dd00',
    authoritative_case_id: 'case_01_powershell_encoded',
    generation_architecture: 'FROZEN_DEMO',
    error_code: null,
    safe_error_message: null,
    started_at: '2026-11-05T12:00:00Z',
    completed_at: '2026-11-05T12:00:01Z',
    steps: [],
    evidence_snapshot: null,
    detection_specification: null,
  },
  rule: {
    id: 'rule-uuid-auth-001',
    logical_rule_id: 'LR-WIN-PS-001',
    version: 1,
    title: 'Suspicious Encoded PowerShell Execution Sigma Rule',
    level: 'high',
    status: 'RULE_READY',
    artifact_sha256: 'a1b2c3d4e5f6',
    authoritative_case_id: 'case_01_powershell_encoded',
    created_at: '2026-11-05T12:00:01Z',
  },
};

describe('Authoritative Benchmark Cases Integration (/cases)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', redirect: '/cases' },
        { path: '/cases', component: AuthoritativeCasesView },
        { path: '/generation-runs/:runId', component: { template: '<div>Run Detail</div>' } },
        { path: '/rules/:ruleId', component: { template: '<div>Rule Detail</div>' } },
      ],
    });

    vi.spyOn(caseService, 'listAuthoritative').mockResolvedValue([
      mockCaseSummary1,
      mockCaseSummary2,
    ]);
    vi.spyOn(caseService, 'getAuthoritative').mockImplementation(async (caseId: string) => {
      if (caseId === 'case_02_scheduled_task') return mockCaseDetail2;
      return mockCaseDetail1;
    });
    vi.spyOn(caseService, 'openAuthoritative').mockResolvedValue(mockOpenResponse);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function createWrapper() {
    return mount(AuthoritativeCasesView, {
      global: {
        plugins: [router],
        stubs: {
          RouterLink: true,
        },
      },
    });
  }

  // 1. Initial list fetch
  it('1. performs initial list fetch on mount', async () => {
    createWrapper();
    await flushPromises();

    expect(caseService.listAuthoritative).toHaveBeenCalledTimes(1);
  });

  // 2. API cases render
  it('2. renders cases returned from API in catalog', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const caseCards = wrapper.findAll('.case-card');
    expect(caseCards.length).toBe(2);
    expect(wrapper.text()).toContain('case_01_powershell_encoded');
    expect(wrapper.text()).toContain('case_02_scheduled_task');
  });

  // 3. No hardcoded case fallback
  it('3. does not render hardcoded fallback fixtures if API returns custom data', async () => {
    const customSummary: AuthoritativeCaseSummary = {
      case_id: 'case_custom_apt_test',
      ticket_id: 'TICKET-CUSTOM-999',
      title: 'Custom Injected APT Threat',
      severity: 'CRITICAL',
      logical_rule_id: 'LR-CUSTOM-999',
      research_checkpoint: 'f38dd00',
      generation_run_id: null,
      rule_id: null,
      generation_architecture: null,
      replay_status: null,
      evaluation_status: null,
      cti_sources: null,
    };
    (caseService.listAuthoritative as any).mockResolvedValueOnce([customSummary]);
    (caseService.getAuthoritative as any).mockResolvedValueOnce({
      ...mockCaseDetail1,
      case_id: 'case_custom_apt_test',
      title: 'Custom Injected APT Threat',
    });

    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('case_custom_apt_test');
    expect(wrapper.text()).not.toContain('case_02_scheduled_task');
  });

  // 4. Empty state
  it('4. displays EmptyState component when API returns no cases', async () => {
    (caseService.listAuthoritative as any).mockResolvedValueOnce([]);

    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.find('.empty-wrap').exists()).toBe(true);
    expect(wrapper.text()).toContain('No authoritative benchmark cases available');
    expect(wrapper.findAll('.case-card').length).toBe(0);
  });

  // 5. List error
  it('5. displays ErrorPanel on list fetch failure and retries on action', async () => {
    (caseService.listAuthoritative as any).mockRejectedValueOnce(
      new ApiError(500, 'Database unavailable', 'DB_ERROR')
    );

    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.find('.error-wrap').exists()).toBe(true);
    expect(wrapper.text()).toContain('Database unavailable');

    // Click retry
    const retryBtn = wrapper.find('.error-wrap button');
    expect(retryBtn.exists()).toBe(true);
    (caseService.listAuthoritative as any).mockResolvedValueOnce([mockCaseSummary1]);
    await retryBtn.trigger('click');
    await flushPromises();

    expect(caseService.listAuthoritative).toHaveBeenCalledTimes(2);
    expect(wrapper.text()).toContain('case_01_powershell_encoded');
  });

  // 6. First case selection
  it('6. automatically selects the first case on initial list load', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const store = useCasesStore();
    expect(store.selectedCaseId).toBe('case_01_powershell_encoded');
    expect(caseService.getAuthoritative).toHaveBeenCalledWith('case_01_powershell_encoded');
  });

  // 7. Selection calls detail endpoint
  it('7. calls getAuthoritative when user clicks a different case', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const cards = wrapper.findAll('.case-card');
    expect(cards.length).toBe(2);

    await cards[1].trigger('click');
    await flushPromises();

    expect(caseService.getAuthoritative).toHaveBeenCalledWith('case_02_scheduled_task');
    const store = useCasesStore();
    expect(store.selectedCaseId).toBe('case_02_scheduled_task');
    expect(wrapper.text()).toContain('Scheduled Task Creation via Schtasks');
  });

  // 8. Stale detail response race protection
  it('8. discards stale detail response when race condition occurs', async () => {
    let resolveCase1: (val: any) => void;
    let resolveCase2: (val: any) => void;

    const promise1 = new Promise((resolve) => {
      resolveCase1 = resolve;
    });
    const promise2 = new Promise((resolve) => {
      resolveCase2 = resolve;
    });

    (caseService.getAuthoritative as any).mockImplementation((caseId: string) => {
      if (caseId === 'case_01_powershell_encoded') return promise1;
      if (caseId === 'case_02_scheduled_task') return promise2;
      return Promise.resolve(mockCaseDetail1);
    });

    const store = useCasesStore();
    store.items = [mockCaseSummary1, mockCaseSummary2];

    // Click case 1 then immediately case 2
    const p1 = store.selectCase('case_01_powershell_encoded');
    const p2 = store.selectCase('case_02_scheduled_task');

    // Case 2 resolves first
    resolveCase2!(mockCaseDetail2);
    await p2;

    expect(store.selectedCaseId).toBe('case_02_scheduled_task');
    expect(store.selectedCase?.case_id).toBe('case_02_scheduled_task');

    // Case 1 resolves late
    resolveCase1!(mockCaseDetail1);
    await p1;

    // Must NOT have overwritten Case 2
    expect(store.selectedCaseId).toBe('case_02_scheduled_task');
    expect(store.selectedCase?.case_id).toBe('case_02_scheduled_task');
  });

  // 9. Detail renders authoritative values only
  it('9. renders verified fields from AuthoritativeCaseDetail', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('case_01_powershell_encoded');
    expect(wrapper.text()).toContain('TICKET-LLM-001');
    expect(wrapper.text()).toContain('LR-WIN-PS-001');
    expect(wrapper.text()).toContain('f38dd00');
    expect(wrapper.text()).toContain('Adversary executes obfuscated base64 encoded command string');
    expect(wrapper.text()).toContain('MITRE ATT&CK T1059.001');
    expect(wrapper.text()).toContain('synthetic evtx fixture');
  });

  // 10. No fabricated evaluation/replay statuses
  it('10. does not render fake evaluation badges when status is null', async () => {
    const detailWithoutStatuses: AuthoritativeCaseDetail = {
      ...mockCaseDetail1,
      replay_status: null,
      evaluation_status: null,
    };
    (caseService.getAuthoritative as any).mockResolvedValueOnce(detailWithoutStatuses);

    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.find('.meta-tile:has(.tile-label:contains("REPLAY STATUS"))').exists()).toBe(false);
    expect(wrapper.text()).not.toContain('PARTIALLY_EVALUATED');
    expect(wrapper.text()).not.toContain('TOOL_ERROR');
  });

  // 11. Open Case calls POST endpoint
  it('11. invokes caseService.openAuthoritative when Open Case button is clicked', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const openBtn = wrapper.find('button[aria-label="Open Case"]');
    expect(openBtn.exists()).toBe(true);

    await openBtn.trigger('click');
    await flushPromises();

    expect(caseService.openAuthoritative).toHaveBeenCalledWith('case_01_powershell_encoded');
  });

  // 12. Open button disabled while pending
  it('12. disables Open Case button while request is in-flight', async () => {
    let resolveOpen: (val: any) => void;
    (caseService.openAuthoritative as any).mockImplementationOnce(() => {
      return new Promise((resolve) => {
        resolveOpen = resolve;
      });
    });

    const wrapper = createWrapper();
    await flushPromises();

    const openBtn = wrapper.find('button[aria-label="Open Case"]');
    await openBtn.trigger('click');

    const store = useCasesStore();
    expect(store.openLoading).toBe(true);
    expect(openBtn.attributes('disabled')).toBeDefined();

    resolveOpen!(mockOpenResponse);
    await flushPromises();

    expect(store.openLoading).toBe(false);
  });

  // 13. Open success result
  it('13. displays projected generation run details upon open success', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const openBtn = wrapper.find('button[aria-label="Open Case"]');
    await openBtn.trigger('click');
    await flushPromises();

    expect(wrapper.find('.open-success-section').exists()).toBe(true);
    expect(wrapper.text()).toContain('Case Successfully Projected');
    expect(wrapper.text()).toContain('run-uuid-auth-001');
    expect(wrapper.text()).toContain('RULE_READY');
  });

  // 14. Generation-run navigation only when ID exists
  it('14. navigates to /generation-runs/:id when Inspect Generation Run CTA is clicked', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const wrapper = createWrapper();
    await flushPromises();

    const openBtn = wrapper.find('button[aria-label="Open Case"]');
    await openBtn.trigger('click');
    await flushPromises();

    const inspectCta = wrapper.find('.open-success-section button[aria-label="Inspect Generation Run"]');
    expect(inspectCta.exists()).toBe(true);

    await inspectCta.trigger('click');
    expect(pushSpy).toHaveBeenCalledWith('/generation-runs/run-uuid-auth-001');
  });

  // 15. Open error handling
  it('15. renders localized ErrorPanel on open failure', async () => {
    (caseService.openAuthoritative as any).mockRejectedValueOnce(
      new ApiError(409, 'Case projection conflict occurred', 'PROJECTION_CONFLICT')
    );

    const wrapper = createWrapper();
    await flushPromises();

    const openBtn = wrapper.find('button[aria-label="Open Case"]');
    await openBtn.trigger('click');
    await flushPromises();

    expect(wrapper.find('.open-error-section').exists()).toBe(true);
    expect(wrapper.text()).toContain('Case projection conflict occurred');
    expect(wrapper.text()).toContain('PROJECTION_CONFLICT');
  });

  // 16. generationRunId failure CTA
  it('16. displays Inspect Failed Run CTA when ApiError contains generationRunId', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const errWithRunId = new ApiError(
      500,
      'Pipeline execution failed at STAGE_8',
      'GENERATION_FAILED',
      'DRAFT_GENERATED',
      'failed-run-999'
    );
    (caseService.openAuthoritative as any).mockRejectedValueOnce(errWithRunId);

    const wrapper = createWrapper();
    await flushPromises();

    const openBtn = wrapper.find('button[aria-label="Open Case"]');
    await openBtn.trigger('click');
    await flushPromises();

    const failedRunBtn = wrapper.find('button[aria-label="Inspect Failed Generation Run"]');
    expect(failedRunBtn.exists()).toBe(true);

    await failedRunBtn.trigger('click');
    expect(pushSpy).toHaveBeenCalledWith('/generation-runs/failed-run-999');
  });

  // 17. No polling
  it('17. does not register any setInterval polling loops', async () => {
    const setIntervalSpy = vi.spyOn(window, 'setInterval');

    createWrapper();
    await flushPromises();

    expect(setIntervalSpy).not.toHaveBeenCalled();
  });

  // 18. No WebSocket
  it('18. does not instantiate WebSocket connection', async () => {
    const wsSpy = vi.fn();
    (global as any).WebSocket = wsSpy;

    createWrapper();
    await flushPromises();

    expect(wsSpy).not.toHaveBeenCalled();
  });

  // 19. No SSE
  it('19. does not instantiate EventSource SSE stream', async () => {
    const sseSpy = vi.fn();
    (global as any).EventSource = sseSpy;

    createWrapper();
    await flushPromises();

    expect(sseSpy).not.toHaveBeenCalled();
  });

  // 20. Responsive structural classes
  it('20. includes responsive layout container and column classes', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.find('.cases-layout').exists()).toBe(true);
    expect(wrapper.find('.cases-list-column').exists()).toBe(true);
    expect(wrapper.find('.cases-detail-column').exists()).toBe(true);
  });

  // 21. Visual hero/list/detail structure & no legacy aggregate cards
  it('21. verifies PageHero, selected card glow class, and absence of fake aggregate cards', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    // PageHero exists
    expect(wrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);

    // Selected case has .is-selected class
    const selectedCards = wrapper.findAll('.case-card.is-selected');
    expect(selectedCards.length).toBe(1);

    // No legacy unsupported cards ("Replay Tool Errors", "Partially Evaluated")
    expect(wrapper.text()).not.toContain('Replay Tool Errors');
    expect(wrapper.text()).not.toContain('Partially Evaluated');
  });

  // 22. refresh with existing selected case: list called once, detail called once
  it('22. refresh with an existing selected case calls list and detail endpoints once each', async () => {
    const store = useCasesStore();
    await store.loadCases();
    await flushPromises();

    expect(store.selectedCaseId).toBe('case_01_powershell_encoded');

    vi.clearAllMocks();

    await store.refresh();
    await flushPromises();

    expect(caseService.listAuthoritative).toHaveBeenCalledTimes(1);
    expect(caseService.getAuthoritative).toHaveBeenCalledTimes(1);
    expect(caseService.getAuthoritative).toHaveBeenCalledWith('case_01_powershell_encoded');
  });

  // 23. refresh with no prior selection: first case auto-selected, detail called once
  it('23. refresh when there was no prior selection auto-selects first case with exactly one detail fetch', async () => {
    const store = useCasesStore();
    expect(store.selectedCaseId).toBeNull();

    vi.clearAllMocks();

    await store.refresh();
    await flushPromises();

    expect(caseService.listAuthoritative).toHaveBeenCalledTimes(1);
    expect(caseService.getAuthoritative).toHaveBeenCalledTimes(1);
    expect(store.selectedCaseId).toBe('case_01_powershell_encoded');
  });

  // 24. empty refreshed catalog: selectedCaseId and selectedCase become null
  it('24. empty refreshed catalog sets selectedCaseId and selectedCase to null', async () => {
    const store = useCasesStore();
    await store.loadCases();
    expect(store.selectedCaseId).toBe('case_01_powershell_encoded');
    expect(store.selectedCase).not.toBeNull();

    // Now API returns empty
    (caseService.listAuthoritative as any).mockResolvedValueOnce([]);

    await store.refresh();
    await flushPromises();

    expect(store.items).toHaveLength(0);
    expect(store.selectedCaseId).toBeNull();
    expect(store.selectedCase).toBeNull();
  });

  // 25. Projection Model card is contextual/architectural (IDEMPOTENT)
  it('25. Projection Model card is contextual/architectural (IDEMPOTENT) and does not imply API runtime metric', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('Projection Model');
    expect(wrapper.text()).toContain('IDEMPOTENT');
    expect(wrapper.text()).toContain('Deterministic frozen-case projection');
    expect(wrapper.text()).not.toContain('Projection Capability');
  });

  // 26. AC-A03/AC-A07: Checkpoint is explicitly labeled as benchmark fixture origin
  it('26. labels f38dd00 explicitly as benchmark fixture origin rather than live server runtime claim', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('BENCHMARK FIXTURE ORIGIN');
    expect(wrapper.text()).toContain('Benchmark Fixture Checkpoint');
    expect(wrapper.text()).not.toContain('LIVE RUNTIME CHECKPOINT: f38dd00');
  });

  // 27. E3-B5: FrozenResearchEvidencePanel integration in AuthoritativeCasesView
  it('27. B5-A01/B5-A04: integrates FrozenResearchEvidencePanel with FROZEN disclaimer', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const panel = wrapper.findComponent({ name: 'FrozenResearchEvidencePanel' });
    expect(panel.exists()).toBe(true);
    expect(panel.text()).toContain('FROZEN');
    expect(panel.text()).toContain('Recorded research artifact. Not a live run.');
  });

  // 28. E3-B5: query parameter synchronization (/cases?evidence=<slug>)
  it('28. B5-A12: syncs valid evidence slug and ignores invalid slug without mutation', async () => {
    const router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/cases', component: AuthoritativeCasesView },
      ],
    });
    await router.push('/cases?evidence=scheduled-task');
    await router.isReady();

    const wrapper = mount(AuthoritativeCasesView, {
      global: {
        plugins: [createPinia(), router],
        stubs: {
          PageHero: true,
          PanelCard: false,
          MetricCard: true,
          StatusBadge: true,
          PrimaryButton: true,
          SecondaryButton: true,
          LoadingSkeleton: true,
          EmptyState: true,
          ErrorPanel: true,
        },
      },
    });
    await flushPromises();

    const store = useCasesStore();
    expect(store.selectedCaseId).toBe('case_02_scheduled_task');

    // Invalid slug test
    await router.push('/cases?evidence=unknown_malicious_slug');
    await flushPromises();
    // Must not call openAuthoritative or throw
    expect(caseService.openAuthoritative).not.toHaveBeenCalled();
  });
});
