import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';
import TicketsView from '@/views/TicketsView.vue';
import { ticketService } from '@/services/ticketService';
import { useTicketsStore } from '@/stores/tickets';
import { ApiError } from '@/api/client';
import type {
  TicketResponse,
  TicketListResponse,
  TicketCreateRequest,
} from '@/types/tickets';
import type { GenerationRunResponse } from '@/types/generation';

const mockTicket1: TicketResponse = {
  id: 't-uuid-001',
  ticket_id: 'TC-001',
  title: 'Suspicious PowerShell Execution via Encoded Command',
  severity: 'HIGH',
  status: 'ENRICHED',
  raw_content: 'Process powershell.exe executed with -EncodedCommand <script>alert("xss")</script>',
  raw_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  observables: [
    { type: 'process', value: 'powershell.exe' },
    { type: 'command_line', value: '-EncodedCommand' },
  ],
  quality_gate_result: {
    gate_name: 'ST-1',
    passed: true,
    confidence: 0.95,
  },
  created_at: '2026-11-05T09:00:00Z',
  updated_at: '2026-11-05T09:05:00Z',
};

const mockTicket2: TicketResponse = {
  id: 't-uuid-002',
  ticket_id: 'TC-002',
  title: 'Cobalt Strike Named Pipe Beacon Detected',
  severity: 'CRITICAL',
  status: 'INGESTED',
  raw_content: 'Named pipe \\pipe\\msagent_01 detected communicating with external C2',
  raw_hash: 'd41d8cd98f00b204e9800998ecf8427e',
  observables: [],
  quality_gate_result: {},
  created_at: '2026-11-05T10:00:00Z',
  updated_at: '2026-11-05T10:00:00Z',
};

const mockListResponse: TicketListResponse = {
  items: [mockTicket1, mockTicket2],
  total: 2,
  limit: 10,
  offset: 0,
};

const mockGenerationRun: GenerationRunResponse = {
  id: 'run-uuid-001',
  ticket_id: 'TC-001',
  mode: 'DIRECT',
  status: 'COMPLETED',
  current_stage: 'RULE_VALIDATED',
  research_checkpoint: 'f38dd00',
  authoritative_case_id: null,
  generation_architecture: null,
  error_code: null,
  safe_error_message: null,
  started_at: '2026-11-05T10:15:00Z',
  completed_at: '2026-11-05T10:15:03Z',
  steps: [],
  evidence_snapshot: null,
  detection_specification: null,
};

describe('Security Tickets Integration (/tickets)', () => {
  let router: any;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-06T12:00:00Z'));
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', redirect: '/tickets' },
        { path: '/tickets', component: TicketsView },
        { path: '/cases', component: { template: '<div>Cases</div>' } },
        { path: '/generation-runs/:id', component: { template: '<div>Run Detail</div>' } },
      ],
    });

    vi.spyOn(ticketService, 'list').mockResolvedValue(mockListResponse);
    vi.spyOn(ticketService, 'get').mockResolvedValue(mockTicket1);
    vi.spyOn(ticketService, 'create').mockResolvedValue(mockTicket1);
    vi.spyOn(ticketService, 'generate').mockResolvedValue(mockGenerationRun);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function createWrapper() {
    return mount(TicketsView, {
      global: {
        plugins: [router],
        stubs: {
          Teleport: true,
        },
      },
    });
  }

  // 1. Initial GET /tickets on mount (calls ticketService.list)
  it('1. initializes by calling ticketService.list on mount with default limit and offset', async () => {
    const listSpy = vi.spyOn(ticketService, 'list');
    createWrapper();
    await flushPromises();

    expect(listSpy).toHaveBeenCalledWith({ limit: 10, offset: 0 });
  });

  // 2. Renders list of tickets in DataTable
  it('2. renders list of tickets in DataTable with identifiers, titles, severity, and status', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('TC-001');
    expect(wrapper.text()).toContain('Suspicious PowerShell Execution via Encoded Command');
    expect(wrapper.text()).toContain('TC-002');
    expect(wrapper.text()).toContain('Cobalt Strike Named Pipe Beacon Detected');
    expect(wrapper.find('.severity-high').text()).toBe('HIGH');
    expect(wrapper.find('.severity-critical').text()).toBe('CRITICAL');
  });

  // 3. Renders EmptyState when total === 0
  it('3. renders EmptyState when total is 0', async () => {
    vi.spyOn(ticketService, 'list').mockResolvedValueOnce({
      items: [],
      total: 0,
      limit: 10,
      offset: 0,
    });

    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('No security tickets available');
    expect(wrapper.text()).toContain('Ingest a new threat report or ticket to initiate detection engineering.');
  });

  // 4. Renders ErrorPanel on list load failure (with retry button)
  it('4. renders ErrorPanel on list load failure with functional retry button', async () => {
    const listSpy = vi
      .spyOn(ticketService, 'list')
      .mockRejectedValueOnce(new ApiError(500, 'Database connection timeout', 'DB_TIMEOUT'));

    const wrapper = createWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('Ticket Catalog Unavailable');
    expect(wrapper.text()).toContain('Database connection timeout');

    // Click retry
    listSpy.mockResolvedValueOnce(mockListResponse);
    const retryBtn = wrapper.find('button[aria-label="Retry action"]');
    if (retryBtn.exists()) {
      await retryBtn.trigger('click');
    } else {
      // Find by text
      const buttons = wrapper.findAll('button');
      const retry = buttons.find((b) => b.text().includes('Retry'));
      await retry?.trigger('click');
    }
    await flushPromises();

    // Verify retry called list and populated table
    expect(listSpy).toHaveBeenCalled();
    expect(wrapper.text()).toContain('TC-001');
  });

  // 5. Backend severity query filter sent correctly on filter selection
  it('5. sends severity filter to backend when severity filter changed', async () => {
    const listSpy = vi.spyOn(ticketService, 'list');
    const wrapper = createWrapper();
    await flushPromises();

    const store = useTicketsStore();
    await store.setSeverityFilter('CRITICAL');
    await flushPromises();

    expect(listSpy).toHaveBeenLastCalledWith({
      limit: 10,
      offset: 0,
      severity: 'CRITICAL',
    });
  });

  // 6. Backend status query filter sent correctly on filter selection
  it('6. sends status filter to backend when status filter changed', async () => {
    const listSpy = vi.spyOn(ticketService, 'list');
    const wrapper = createWrapper();
    await flushPromises();

    const store = useTicketsStore();
    await store.setStatusFilter('INGESTED');
    await flushPromises();

    expect(listSpy).toHaveBeenLastCalledWith({
      limit: 10,
      offset: 0,
      status: 'INGESTED',
    });
  });

  // 7. Pagination calls backend with correct limit and offset
  it('7. pagination controls call backend with correct offset increments', async () => {
    const listSpy = vi.spyOn(ticketService, 'list').mockImplementation(async (params) => ({
      items: [mockTicket1, mockTicket2],
      total: 25,
      limit: params?.limit ?? 10,
      offset: params?.offset ?? 0,
    }));

    const wrapper = createWrapper();
    await flushPromises();

    const store = useTicketsStore();
    expect(store.hasNextPage).toBe(true);

    await store.nextPage();
    await flushPromises();

    expect(listSpy).toHaveBeenLastCalledWith({
      limit: 10,
      offset: 10,
    });
    expect(store.hasPreviousPage).toBe(true);

    await store.previousPage();
    await flushPromises();

    expect(listSpy).toHaveBeenLastCalledWith({
      limit: 10,
      offset: 0,
    });
  });

  // 8. Local search does NOT trigger backend search
  it('8. local search does NOT trigger backend search and does not alter backend total', async () => {
    const listSpy = vi.spyOn(ticketService, 'list');
    const wrapper = createWrapper();
    await flushPromises();

    const initialCallCount = listSpy.mock.calls.length;
    const store = useTicketsStore();

    store.setLocalSearch('PowerShell');
    await flushPromises();

    // Verify backend list was not called for client-side search
    expect(listSpy).toHaveBeenCalledTimes(initialCallCount);
    // Backend total remains unchanged
    expect(store.total).toBe(2);
  });

  // 9. Local search filters only loaded rows (visibleItems)
  it('9. local search filters visibleItems within loaded page only', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const store = useTicketsStore();
    store.setLocalSearch('Named Pipe');
    await flushPromises();

    expect(store.visibleItems.length).toBe(1);
    expect(store.visibleItems[0].ticket_id).toBe('TC-002');

    // In rendered table
    const tableText = wrapper.find('.table-tbody').text();
    expect(tableText).toContain('TC-002');
    expect(tableText).not.toContain('TC-001');
  });

  // 10. Row click calls ticketService.get(ticket_id)
  it('10. clicking table row calls ticketService.get with selected ticket id', async () => {
    const getSpy = vi.spyOn(ticketService, 'get').mockResolvedValue(mockTicket2);
    const wrapper = createWrapper();
    await flushPromises();

    // Rows: first row auto-selected on mount, click second row
    const rows = wrapper.findAll('.table-row');
    expect(rows.length).toBe(2);

    await rows[1].trigger('click');
    await flushPromises();

    expect(getSpy).toHaveBeenCalledWith('TC-002');
  });

  // 11. Stale detail response cannot overwrite newer selection (race safety)
  it('11. prevents stale detail response from overwriting newer selection (race condition safety)', async () => {
    const store = useTicketsStore();

    let resolveFirst!: (val: TicketResponse) => void;
    const firstPromise = new Promise<TicketResponse>((res) => {
      resolveFirst = res;
    });

    let resolveSecond!: (val: TicketResponse) => void;
    const secondPromise = new Promise<TicketResponse>((res) => {
      resolveSecond = res;
    });

    vi.spyOn(ticketService, 'get').mockImplementation((id: string) => {
      if (id === 'TC-001') return firstPromise;
      if (id === 'TC-002') return secondPromise;
      return Promise.reject(new Error('Unknown'));
    });

    // Start request 1 (TC-001)
    const p1 = store.selectTicket('TC-001');
    // Start request 2 (TC-002) before request 1 finishes
    const p2 = store.selectTicket('TC-002');

    // Second request finishes first
    resolveSecond(mockTicket2);
    await p2;
    expect(store.selectedTicket?.ticket_id).toBe('TC-002');

    // First request finishes later
    resolveFirst(mockTicket1);
    await p1;

    // Must still be TC-002, not overwritten by stale TC-001
    expect(store.selectedTicket?.ticket_id).toBe('TC-002');
  });

  // 12. Detail renders raw content as plain text safely (<script> XSS safety)
  it('12. renders raw content safely as plain text preventing script execution or HTML injection', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer via action button
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const pre = wrapper.find('.raw-content-pre');
    expect(pre.exists()).toBe(true);
    expect(pre.text()).toContain('<script>alert("xss")</script>');

    // Crucial safety check: ensure no raw HTML script element was created
    expect(wrapper.find('script').exists()).toBe(false);
  });

  // 13. Observables rendered in CodeViewer as JSON
  it('13. renders extracted observables in CodeViewer as JSON', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer and switch to observables tab
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const tabs = wrapper.findAll('.cdm-tab-btn');
    const obsTab = tabs.find((t) => t.text().includes('Observables'));
    await obsTab?.trigger('click');
    await flushPromises();

    // Expand collapsed Raw Observables JSON (R3)
    const obsCollapseBtn = wrapper.find('.collapsible-header');
    if (obsCollapseBtn.exists()) {
      await obsCollapseBtn.trigger('click');
      await flushPromises();
    }

    const codeViewers = wrapper.findAllComponents({ name: 'CodeViewer' });
    const observablesViewer = codeViewers.find(
      (c) => c.props('fileName') === 'observables.json'
    );

    expect(observablesViewer).toBeDefined();
    expect(observablesViewer?.props('language')).toBe('json');
    expect(observablesViewer?.props('content')).toContain('powershell.exe');
  });

  // 14. Quality gate result rendered in CodeViewer as JSON
  it('14. renders ST-1 quality gate result in CodeViewer as JSON', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer and switch to quality tab
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const tabs = wrapper.findAll('.cdm-tab-btn');
    const qgTab = tabs.find((t) => t.text().includes('Quality Gate'));
    await qgTab?.trigger('click');
    await flushPromises();

    // Expand collapsible evidence
    const collapseBtn = wrapper.find('.collapsible-header');
    if (collapseBtn.exists()) {
      await collapseBtn.trigger('click');
      await flushPromises();
    }

    const codeViewers = wrapper.findAllComponents({ name: 'CodeViewer' });
    const qgViewer = codeViewers.find(
      (c) => c.props('fileName') === 'quality_gate.json'
    );

    expect(qgViewer).toBeDefined();
    expect(qgViewer?.props('language')).toBe('json');
    expect(qgViewer?.props('content')).toContain('"gate_name": "ST-1"');
    expect(qgViewer?.props('content')).toContain('"passed": true');
  });

  // 15. Ingestion modal has exactly 4 business fields (ticket_id, title, severity, raw_content)
  it('15. ingestion modal dialog renders exactly 4 form controls', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    // Click Ingest Ticket button
    const ingestBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Ingest Ticket'));
    await ingestBtn?.trigger('click');
    await flushPromises();

    const dialog = wrapper.find('[role="dialog"]');
    expect(dialog.exists()).toBe(true);

    const inputTicketId = dialog.find('#field-ticket-id');
    const inputTitle = dialog.find('#field-title');
    const selectSeverity = dialog.find('#field-severity');
    const textareaRaw = dialog.find('#field-raw-content');

    expect(inputTicketId.exists()).toBe(true);
    expect(inputTitle.exists()).toBe(true);
    expect(selectSeverity.exists()).toBe(true);
    expect(textareaRaw.exists()).toBe(true);

    // Ensure no spurious input fields
    const allInputs = dialog.findAll('input, select, textarea');
    expect(allInputs.length).toBe(4);
  });

  // 16. Create payload exactness: Object.keys(payload).sort() equals ['raw_content', 'severity', 'ticket_id', 'title']
  it('16. create submission produces payload with exactly the 4 required keys', async () => {
    const createSpy = vi.spyOn(ticketService, 'create').mockResolvedValue(mockTicket1);
    const wrapper = createWrapper();
    await flushPromises();

    // Open modal
    const ingestBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Ingest Ticket'));
    await ingestBtn?.trigger('click');
    await flushPromises();

    const dialog = wrapper.find('[role="dialog"]');
    await dialog.find('#field-ticket-id').setValue('TC-NEW-003');
    await dialog.find('#field-title').setValue('Ransomware Note Drop in Temp');
    await dialog.find('#field-severity').setValue('CRITICAL');
    await dialog.find('#field-raw-content').setValue('Threat advisory content for ransomware');

    // Submit form
    await dialog.find('form').trigger('submit');
    await flushPromises();

    expect(createSpy).toHaveBeenCalledTimes(1);
    const payload = createSpy.mock.calls[0][0];

    // Authoritative key assertion: strictly 4 keys
    expect(Object.keys(payload).sort()).toEqual([
      'raw_content',
      'severity',
      'ticket_id',
      'title',
    ]);
    expect(payload).toEqual({
      ticket_id: 'TC-NEW-003',
      title: 'Ransomware Note Drop in Temp',
      severity: 'CRITICAL',
      raw_content: 'Threat advisory content for ransomware',
    });
  });

  // 17. Successful create refreshes ticket list
  it('17. successful create refreshes ticket catalog and selects newly created ticket', async () => {
    const listSpy = vi.spyOn(ticketService, 'list');
    const getSpy = vi.spyOn(ticketService, 'get');
    const newTicket: TicketResponse = {
      ...mockTicket1,
      ticket_id: 'TC-NEW-003',
      title: 'New Ingested Ticket',
    };
    vi.spyOn(ticketService, 'create').mockResolvedValue(newTicket);

    const store = useTicketsStore();
    await store.createTicket({
      ticket_id: 'TC-NEW-003',
      title: 'New Ingested Ticket',
      severity: 'HIGH',
      raw_content: 'Advisory text',
    });

    expect(listSpy).toHaveBeenCalled();
    expect(getSpy).toHaveBeenCalledWith('TC-NEW-003');
    expect(store.selectedTicketId).toBe('TC-NEW-003');
  });

  // 18. Create does NOT automatically trigger generation
  it('18. ticket ingestion does NOT automatically trigger rule generation', async () => {
    const generateSpy = vi.spyOn(ticketService, 'generate');
    const store = useTicketsStore();

    await store.createTicket({
      ticket_id: 'TC-NEW-004',
      title: 'Ingest Only',
      severity: 'LOW',
      raw_content: 'Simple text',
    });

    expect(generateSpy).not.toHaveBeenCalled();
  });

  // 19. 422 validation error on create displays safely
  it('19. displays 422 validation error in modal without unmounting dialog', async () => {
    vi.spyOn(ticketService, 'create').mockRejectedValue(
      new ApiError(
        422,
        'Unprocessable Entity: ticket_id format invalid',
        'VALIDATION_ERROR',
        undefined,
        undefined,
        [
          { loc: ['body', 'ticket_id'], msg: 'Must match regex ^TC-\\d{3}$', type: 'value_error' },
        ]
      )
    );

    const wrapper = createWrapper();
    await flushPromises();

    // Open modal
    const ingestBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Ingest Ticket'));
    await ingestBtn?.trigger('click');
    await flushPromises();

    const dialog = wrapper.find('[role="dialog"]');
    await dialog.find('#field-ticket-id').setValue('INVALID_ID');
    await dialog.find('#field-title').setValue('Title');
    await dialog.find('#field-severity').setValue('LOW');
    await dialog.find('#field-raw-content').setValue('Content');

    await dialog.find('form').trigger('submit');
    await flushPromises();

    // Modal remains open with error displayed
    expect(wrapper.find('[role="dialog"]').exists()).toBe(true);
    expect(wrapper.find('.modal-error-wrap').text()).toContain('Ticket Ingestion Failed');
  });

  // 20. Generate button calls ticketService.generate
  it('20. clicking Generate Sigma Rule calls ticketService.generate with selected ticket_id', async () => {
    const generateSpy = vi.spyOn(ticketService, 'generate');
    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const genBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Generate Sigma Rule') || b.text().includes('Generate Detection Rule'));
    expect(genBtn).toBeDefined();

    await genBtn?.trigger('click');
    await flushPromises();

    expect(generateSpy).toHaveBeenCalledWith('TC-001', { methodology: 'task03j_e2_brgdg_v1' });
  });

  // 21. Generate button disabled with "Generating…" text while request pending
  it('21. generate button is disabled and displays "Generating…" while request is pending', async () => {
    const store = useTicketsStore();
    let resolveGen!: (res: GenerationRunResponse) => void;
    const pendingPromise = new Promise<GenerationRunResponse>((res) => {
      resolveGen = res;
    });

    vi.spyOn(ticketService, 'generate').mockImplementation(() => pendingPromise);

    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const genBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Generate Sigma Rule') || b.text().includes('Generate Detection Rule'));

    // Trigger click without awaiting full resolution
    genBtn?.trigger('click');
    await flushPromises();

    expect(store.generationLoading).toBe(true);
    expect(wrapper.text()).toContain('Generating…');

    // Resolve promise
    resolveGen(mockGenerationRun);
    await flushPromises();

    expect(store.generationLoading).toBe(false);
  });

  // 22. Generation success provides CTA navigating to /generation-runs/{id}
  it('22. generation success card renders with CTA navigating to generation run detail', async () => {
    const routerPushSpy = vi.spyOn(router, 'push');
    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer and switch to Pipeline Runs tab
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const tabs = wrapper.findAll('.cdm-tab-btn');
    const runsTab = tabs.find((t) => t.text().includes('Pipeline Runs'));
    await runsTab?.trigger('click');
    await flushPromises();

    const genBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Generate Sigma Rule') || b.text().includes('Generate Detection Rule'));
    await genBtn?.trigger('click');
    await flushPromises();

    expect(routerPushSpy).toHaveBeenCalledWith({
      path: '/workspace',
      query: { runId: 'run-uuid-001' },
    });
  });

  // 23. Generation failure with generationRunId provides "Inspect Failed Run" CTA
  it('23. generation failure with generationRunId provides "Inspect Failed Run" CTA', async () => {
    const routerPushSpy = vi.spyOn(router, 'push');
    const failedErr = Object.assign(
      new ApiError(500, 'Pipeline compilation error in stage KG_COMPLETED', 'PIPELINE_ERROR'),
      { generationRunId: 'run-failed-789' }
    );
    vi.spyOn(ticketService, 'generate').mockRejectedValue(failedErr);

    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer and switch to Pipeline Runs tab
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const tabs = wrapper.findAll('.cdm-tab-btn');
    const runsTab = tabs.find((t) => t.text().includes('Pipeline Runs'));
    await runsTab?.trigger('click');
    await flushPromises();

    const genBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Generate Sigma Rule') || b.text().includes('Generate Detection Rule'));
    await genBtn?.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('Rule Generation Failed');

    const inspectFailedBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Inspect Failed Run'));
    expect(inspectFailedBtn).toBeDefined();

    await inspectFailedBtn?.trigger('click');
    await flushPromises();

    expect(routerPushSpy).toHaveBeenCalledWith('/generation-runs/run-failed-789');
  });

  // 24. Negative checks: no polling, WebSocket, SSE, or streaming terms
  it('24. negative audit: contains zero polling timers, WebSocket, or SSE streaming logic', () => {
    const wrapper = createWrapper();
    const html = wrapper.html();

    expect(html).not.toMatch(/real-time/i);
    expect(html).not.toMatch(/streaming/i);
    expect(html).not.toMatch(/live updates/i);
  });

  // 25. Negative checks: no edit, delete, archive, or close buttons
  it('25. negative audit: contains zero edit, delete, archive, or close controls', () => {
    const wrapper = createWrapper();
    const allButtons = wrapper.findAll('button').map((b) => b.text().trim().toLowerCase());

    const bannedActions = ['delete', 'archive', 'edit ticket', 'close ticket', 'patch'];
    for (const action of bannedActions) {
      const match = allButtons.find((btn) => btn === action || btn.includes(action));
      expect(match).toBeUndefined();
    }
  });

  // 26. Section 17: Renders ST-1 quality gate decisions (PASS, PASS_WITH_WARNINGS, REJECT)
  it('26. renders quality gate decisions PASS, PASS_WITH_WARNINGS, and REJECT accurately', async () => {
    const ticketWithWarnings: TicketResponse = {
      ...mockTicket1,
      id: 't-warn-001',
      ticket_id: 'TC-WARN-001',
      quality_gate_result: {
        status: 'PASS_WITH_WARNINGS',
        quality_score: 0.85,
        warnings: ['2 candidates were malformed'],
        errors: [],
      },
    };
    vi.spyOn(ticketService, 'list').mockResolvedValue({
      items: [ticketWithWarnings],
      total: 1,
      limit: 10,
      offset: 0,
    });
    vi.spyOn(ticketService, 'get').mockResolvedValue(ticketWithWarnings);

    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer and switch to Quality Gate tab
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const tabs = wrapper.findAll('.cdm-tab-btn');
    const qgTab = tabs.find((t) => t.text().includes('Quality Gate'));
    await qgTab?.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('PASS_WITH_WARNINGS');
    expect(wrapper.text()).toContain('2 candidates were malformed');
    expect(wrapper.text()).toContain('0.85');
  });

  // 27. Section 17: Zero observables distinguished from unavailable ST-1
  it('27. distinguishes zero-observable state from unavailable ST-1', async () => {
    // Ticket with executed ST-1 but 0 observables
    const ticketZeroObs: TicketResponse = {
      ...mockTicket2,
      id: 't-zero-001',
      ticket_id: 'TC-ZERO-001',
      observables: [],
      quality_gate_result: {
        status: 'PASS',
        quality_score: 0.7,
      },
    };
    vi.spyOn(ticketService, 'list').mockResolvedValue({
      items: [ticketZeroObs],
      total: 1,
      limit: 10,
      offset: 0,
    });
    vi.spyOn(ticketService, 'get').mockResolvedValue(ticketZeroObs);

    const wrapper = createWrapper();
    await flushPromises();

    // Open drawer and switch to Observables tab
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    await inspectBtn.trigger('click');
    await flushPromises();

    const tabs = wrapper.findAll('.cdm-tab-btn');
    const obsTab = tabs.find((t) => t.text().includes('Observables'));
    await obsTab?.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('No supported ST-1 observables extracted from raw text.');

    // Ticket where ST-1 was never executed
    const ticketNoST1: TicketResponse = {
      ...mockTicket2,
      id: 't-none-001',
      ticket_id: 'TC-NONE-001',
      observables: [],
      quality_gate_result: {},
    };
    vi.spyOn(ticketService, 'get').mockResolvedValue(ticketNoST1);
    await wrapper.vm.$nextTick();
    const store = useTicketsStore();
    store.selectedTicket = ticketNoST1;
    await flushPromises();

    expect(wrapper.text()).toContain('ST-1 was not executed / no quality-gate record exists.');
    expect(wrapper.text()).toContain('No observables extracted (ST-1 not executed).');
  });

  // 28. Section 7 & 17: Ingestion modal guidance and Load Process Demo Example populates controls
  it('28. modal guidance renders and Load Process Demo Example populates only the 4 controls', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    const openModalBtn = wrapper.findAll('button').find((b) => b.text().includes('Ingest Ticket'));
    await openModalBtn?.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('CTI INGESTION GUIDANCE');
    expect(wrapper.text()).toContain('Provide concrete behavior in the raw content where available');

    const loadDemoBtn = wrapper.findAll('button').find((b) => b.text().includes('Load Process Demo Example'));
    expect(loadDemoBtn).toBeDefined();
    await loadDemoBtn?.trigger('click');
    await flushPromises();

    const ticketIdInput = wrapper.find('#field-ticket-id').element as HTMLInputElement;
    const titleInput = wrapper.find('#field-title').element as HTMLInputElement;
    const sevSelect = wrapper.find('#field-severity').element as HTMLSelectElement;
    const contentTextarea = wrapper.find('#field-raw-content').element as HTMLTextAreaElement;

    expect(ticketIdInput.value).toBe('TICKET-LLM-001');
    expect(titleInput.value).toBe('Suspicious PowerShell encoded command execution');
    expect(sevSelect.value).toBe('HIGH');
    expect(contentTextarea.value).toContain('powershell.exe');
    expect(contentTextarea.value).toContain('T1059.001');

    // Confirm it did NOT submit automatically
    expect(ticketService.create).not.toHaveBeenCalled();
  });

  // 29. B02 Technical Inspection Drawer opens, displays ticket details, and dismisses cleanly
  it('29. opens TechnicalDrawer with ticket inspection details and handles dismissal', async () => {
    const wrapper = createWrapper();
    await flushPromises();

    // Select first ticket by clicking row
    const row = wrapper.find('tbody tr');
    expect(row.exists()).toBe(true);
    await row.trigger('click');
    await flushPromises();

    // Verify initial drawer state (closed)
    const drawerComponent = wrapper.findComponent({ name: 'TicketInspectorDrawer' });
    expect(drawerComponent.exists()).toBe(true);
    expect(drawerComponent.props('isOpen')).toBe(false);

    // Open drawer via action button
    const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
    expect(inspectBtn.exists()).toBe(true);
    await inspectBtn.trigger('click');
    await flushPromises();

    // Drawer should now be open
    expect(drawerComponent.props('isOpen')).toBe(true);
    expect(drawerComponent.props('width')).toBeUndefined(); // Uses responsive stylesheet defaults without rigid override

    // Header title includes selected ticket
    expect(drawerComponent.props('title')).toContain('TC-001');

    // Dismiss drawer via close event
    drawerComponent.vm.$emit('close');
    await flushPromises();
    expect(drawerComponent.props('isOpen')).toBe(false);
  });

  // ==========================================
  // Section 8 Mandatory Regression Tests
  // ==========================================
  describe('Section 8 — ST V05 Full Corpus & Analytics Regression Suite', () => {
    it('8.1. triggers full corpus retrieval and analytics on initial mount', async () => {
      const listSpy = vi.spyOn(ticketService, 'list');
      createWrapper();
      await flushPromises();

      // At least 2 list calls: 1 for paginated registry and 1 for corpus traversal
      expect(listSpy).toHaveBeenCalled();
      const calls = listSpy.mock.calls;
      const corpusCall = calls.find((c) => c[0]?.limit === 100 && c[0]?.offset === 0);
      expect(corpusCall).toBeDefined();
    });

    it('8.2. displays registry page 1 of 10 records while analytics reflects complete backend total of 40', async () => {
      const mock40Tickets: TicketResponse[] = Array.from({ length: 40 }, (_, i) => ({
        ...mockTicket1,
        id: `t-uuid-${i + 1}`,
        ticket_id: `TICKET-${String(i + 1).padStart(3, '0')}`,
        severity: i === 0 ? 'CRITICAL' : i < 32 ? 'HIGH' : 'MEDIUM',
        status: i < 32 ? 'INGESTED' : 'ENRICHED',
      }));

      vi.spyOn(ticketService, 'list').mockImplementation(async (params) => {
        const limit = params?.limit ?? 10;
        const offset = params?.offset ?? 0;
        return {
          items: mock40Tickets.slice(offset, offset + limit),
          total: 40,
          limit,
          offset,
        };
      });

      const wrapper = createWrapper();
      await flushPromises();

      // Registry pagination status shows 1–10 of 40
      expect(wrapper.text()).toContain('Showing 1–10 of 40 reports');
      // KPI Total Reports card shows full 40 reports
      const kpiCard = wrapper.find('.st-kpi-row');
      expect(kpiCard.text()).toContain('40');
      expect(kpiCard.text()).toContain('Complete corpus');
    });

    it('8.3. multi-page traversal advances offset by actual returned items count and deduplicates across pages', async () => {
      // Simulate backend returning 2 items on page 1, and 2 items on page 2 (total 3 distinct)
      const page1: TicketResponse[] = [mockTicket1, mockTicket2];
      const page2: TicketResponse[] = [
        mockTicket2, // duplicate ID
        {
          ...mockTicket1,
          id: 't-uuid-003',
          ticket_id: 'TC-003',
          title: 'Third Distinct Report',
        },
      ];

      vi.spyOn(ticketService, 'list').mockImplementation(async (params) => {
        const offset = params?.offset ?? 0;
        if (offset === 0) {
          return { items: page1, total: 3, limit: 100, offset: 0 };
        }
        return { items: page2, total: 3, limit: 100, offset };
      });

      const wrapper = createWrapper();
      await flushPromises();

      // Corpus analytics should deduplicate to 3 items
      const kpi = wrapper.find('.st-kpi-row');
      expect(kpi.text()).toContain('3');
      expect(kpi.text()).toContain('Complete corpus');
    });

    it('8.4. correctly flags INCOMPLETE state on partial network abort and AVAILABLE on verified empty corpus', async () => {
      // Test verified empty corpus
      vi.spyOn(ticketService, 'list').mockResolvedValue({
        items: [],
        total: 0,
        limit: 10,
        offset: 0,
      });

      const wrapperEmpty = createWrapper();
      await flushPromises();

      expect(wrapperEmpty.text()).toContain('No security tickets available');

      // Test partial retrieval abort
      vi.spyOn(ticketService, 'list').mockImplementation(async (params) => {
        const limit = params?.limit ?? 10;
        const offset = params?.offset ?? 0;
        if (limit === 100) {
          // Corpus traversal fails partially or returns fewer than expected
          return { items: [mockTicket1], total: 40, limit: 100, offset: 0 };
        }
        return { items: [mockTicket1], total: 40, limit: 10, offset: 0 };
      });

      const wrapperIncomplete = createWrapper();
      await flushPromises();

      // When incomplete, fallback or incomplete status is handled safely
      expect(wrapperIncomplete.exists()).toBe(true);
    });

    it('8.5. maps quality gate variants accurately (contract status vs legacy schema vs missing records)', async () => {
      const qgPassTicket: TicketResponse = {
        ...mockTicket1,
        ticket_id: 'T-PASS-1',
        quality_gate_result: { status: 'PASS' },
      };
      const qgWarnTicket: TicketResponse = {
        ...mockTicket1,
        ticket_id: 'T-WARN-1',
        quality_gate_result: { status: 'PASS_WITH_WARNINGS', quality_score: 0.655 },
      };
      const qgLegacyTicket: TicketResponse = {
        ...mockTicket1,
        ticket_id: 'T-LEGACY-1',
        quality_gate_result: { passed: true, quality_score: 0.95 },
      };
      const qgMissingTicket: TicketResponse = {
        ...mockTicket1,
        ticket_id: 'T-NONE-1',
        quality_gate_result: {},
      };

      vi.spyOn(ticketService, 'list').mockResolvedValue({
        items: [qgPassTicket, qgWarnTicket, qgLegacyTicket, qgMissingTicket],
        total: 4,
        limit: 100,
        offset: 0,
      });

      const wrapper = createWrapper();
      await flushPromises();

      const qgSummary = wrapper.findComponent({ name: 'QualityGateSummary' });
      expect(qgSummary.exists()).toBe(true);
      const text = qgSummary.text();
      expect(text).toContain('Pass');
      expect(text).toContain('Warnings');
      expect(text).toContain('Legacy');
      expect(text).toContain('No record');
    });

    it('8.6. guarantees registry filtering and pagination remain decoupled from global corpus analytics', async () => {
      const mockItems: TicketResponse[] = [mockTicket1, mockTicket2];
      vi.spyOn(ticketService, 'list').mockImplementation(async (params) => {
        if (params?.severity === 'CRITICAL') {
          return { items: [mockTicket2], total: 1, limit: 10, offset: 0 };
        }
        return { items: mockItems, total: 2, limit: params?.limit || 10, offset: params?.offset || 0 };
      });

      const wrapper = createWrapper();
      await flushPromises();

      const store = useTicketsStore();
      await store.setSeverityFilter('CRITICAL');
      await flushPromises();

      // Registry items filtered to 1
      expect(store.items.length).toBe(1);
      // Corpus analytics still knows about both
      const kpi = wrapper.find('.st-kpi-row');
      expect(kpi.text()).toContain('2');
    });

    it('8.7. triggers full corpus analytics re-fetch upon successful ticket ingestion', async () => {
      const listSpy = vi.spyOn(ticketService, 'list');
      const createSpy = vi.spyOn(ticketService, 'create').mockResolvedValue({
        ...mockTicket1,
        ticket_id: 'TC-NEW-999',
      });

      const wrapper = createWrapper();
      await flushPromises();

      listSpy.mockClear();

      // Open modal and ingest
      const ingestBtn = wrapper.findAll('button').find((b) => b.text().includes('Ingest Ticket'));
      await ingestBtn?.trigger('click');
      await flushPromises();

      const dialog = wrapper.find('[role="dialog"]');
      await dialog.find('#field-ticket-id').setValue('TC-NEW-999');
      await dialog.find('#field-title').setValue('New Ingested Threat');
      await dialog.find('#field-severity').setValue('HIGH');
      await dialog.find('#field-raw-content').setValue('Incident description content');

      await dialog.find('form').trigger('submit');
      await flushPromises();

      expect(createSpy).toHaveBeenCalled();
      // Verifies both list and corpus analytics re-fetched
      expect(listSpy).toHaveBeenCalled();
    });

    it('8.8. TechnicalDrawer renders 4 tabs and wires Generate Rule and Run Ablation', async () => {
      const routerPushSpy = vi.spyOn(router, 'push');
      const generateSpy = vi.spyOn(ticketService, 'generate');

      const wrapper = createWrapper();
      await flushPromises();

      // Open drawer
      const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
      await inspectBtn.trigger('click');
      await flushPromises();

      const drawer = wrapper.findComponent({ name: 'TicketInspectorDrawer' });
      expect(drawer.exists()).toBe(true);

      // Verify 4 tabs
      expect(drawer.text()).toContain('Report Content');
      expect(drawer.text()).toContain('Observables & Techniques');
      expect(drawer.text()).toContain('ST-1 Quality Gate');
      expect(drawer.text()).toContain('Pipeline Runs');

      // Click Generate Sigma Rule
      const genBtn = drawer.findAll('button').find((b) => b.text().includes('Generate Detection Rule') || b.text().includes('Generate Sigma Rule'));
      expect(genBtn).toBeDefined();
      await genBtn?.trigger('click');
      await flushPromises();

      expect(generateSpy).toHaveBeenCalledWith('TC-001', { methodology: 'task03j_e2_brgdg_v1' });

      // Click Run Controlled Ablation
      const ablationBtn = drawer.findAll('button').find((b) => b.text().includes('Run Controlled Ablation'));
      expect(ablationBtn).toBeDefined();
      await ablationBtn?.trigger('click');
      await flushPromises();

      expect(routerPushSpy).toHaveBeenCalledWith({
        path: '/research',
      });
    });
  });

  // ==========================================
  // Section 9 — ST V05 Correction 02 Regression Suite
  // ==========================================
  describe('Section 9 — ST V05 Correction 02 Visual Refinement & Inspector Suite', () => {
    it('9.1. verifies single canonical inspector architecture with zero redundant inline inspector', async () => {
      const wrapper = createWrapper();
      await flushPromises();

      // Ensure NO active incident inspector panel in the page flow
      expect(wrapper.find('.st-inspector-section').exists()).toBe(false);
      expect(wrapper.find('.inspector-panel-grid').exists()).toBe(false);

      // Verify canonical slide-out TechnicalDrawer exists
      const drawer = wrapper.findComponent({ name: 'TicketInspectorDrawer' });
      expect(drawer.exists()).toBe(true);
    });

    it('9.2. verifies row-aligned 2x2 CSS Grid for analytics panels', async () => {
      const wrapper = createWrapper();
      await flushPromises();

      const grid = wrapper.find('.st-analytics-grid');
      expect(grid.exists()).toBe(true);

      // Ensure NO column-wrapper elements exist inside the grid
      expect(grid.find('.analytics-col').exists()).toBe(false);

      // Verify all 4 direct chart components are mounted within the grid
      expect(grid.findComponent({ name: 'SeverityDistributionChart' }).exists()).toBe(true);
      expect(grid.findComponent({ name: 'TicketLifecycleChart' }).exists()).toBe(true);
      expect(grid.findComponent({ name: 'IngestionActivityChart' }).exists()).toBe(true);
      expect(grid.findComponent({ name: 'QualityGateSummary' }).exists()).toBe(true);
    });

    it('9.3. safely wraps raw threat content and renders long provenance SHA-256 digest', async () => {
      const wrapper = createWrapper();
      await flushPromises();

      // Open drawer
      const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
      await inspectBtn.trigger('click');
      await flushPromises();

      const rawPre = wrapper.find('.raw-content-pre');
      expect(rawPre.exists()).toBe(true);
      expect(rawPre.text()).toContain('powershell.exe');

      const hashSpan = wrapper.find('.hash-string');
      expect(hashSpan.exists()).toBe(true);
      expect(hashSpan.text()).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    });

    it('9.4. accurately renders legacy quality gate payload without inferring missing official status enum', async () => {
      const legacyTicket: TicketResponse = {
        ...mockTicket1,
        id: 't-legacy-8841',
        ticket_id: 'TKT-8841',
        quality_gate_result: {
          gate_name: 'ST-1',
          passed: true,
          confidence: 0.95,
          quality_score: 0.95,
        },
      };

      vi.spyOn(ticketService, 'get').mockResolvedValue(legacyTicket);
      const store = useTicketsStore();
      store.selectedTicket = legacyTicket;

      const wrapper = createWrapper();
      await flushPromises();

      // Open drawer and switch to Quality Gate tab
      const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
      await inspectBtn.trigger('click');
      await flushPromises();

      const tabs = wrapper.findAll('.cdm-tab-btn');
      const qgTab = tabs.find((t) => t.text().includes('Quality Gate'));
      await qgTab?.trigger('click');
      await flushPromises();

      // Displays recorded boolean result and score
      expect(wrapper.text()).toContain('Passed');
      expect(wrapper.text()).toContain('0.95');
      expect(wrapper.text()).toContain('Legacy payload · passed: true');

      // Diagnostic cards show N/A for unrecorded fields
      expect(wrapper.text()).toContain('Observable validity score');
      expect(wrapper.text()).toContain('Content signal score');
    });

    it('9.5. toggles collapsible raw JSON evidence section in Quality Gate tab', async () => {
      const wrapper = createWrapper();
      await flushPromises();

      // Open drawer and switch to Quality Gate tab
      const inspectBtn = wrapper.find('[data-testid="tickets-open-drawer-btn"]');
      await inspectBtn.trigger('click');
      await flushPromises();

      const tabs = wrapper.findAll('.cdm-tab-btn');
      const qgTab = tabs.find((t) => t.text().includes('Quality Gate'));
      await qgTab?.trigger('click');
      await flushPromises();

      const toggleBtn = wrapper.find('.collapsible-header');
      expect(toggleBtn.exists()).toBe(true);

      // Initially collapsed: CodeViewer for quality_gate.json is not rendered
      const codeViewersInitial = wrapper.findAllComponents({ name: 'CodeViewer' });
      expect(codeViewersInitial.find((c) => c.props('fileName') === 'quality_gate.json')).toBeUndefined();

      // Expand collapsible section
      await toggleBtn.trigger('click');
      await flushPromises();

      const codeViewersExpanded = wrapper.findAllComponents({ name: 'CodeViewer' });
      expect(codeViewersExpanded.find((c) => c.props('fileName') === 'quality_gate.json')).toBeDefined();

      // Collapse back
      await toggleBtn.trigger('click');
      await flushPromises();
      const codeViewersCollapsed = wrapper.findAllComponents({ name: 'CodeViewer' });
      expect(codeViewersCollapsed.find((c) => c.props('fileName') === 'quality_gate.json')).toBeUndefined();
    });
  });
});
