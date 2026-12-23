import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';
import ActivityFeedView from '@/views/ActivityFeedView.vue';
import { webhookService } from '@/services/webhookService';
import { useActivityStore } from '@/stores/activity';
import type { WebhookDeliveryListResponse, WebhookDeliveryResponse } from '@/types/webhooks';

const mockDeliveryGenCompleted: WebhookDeliveryResponse = {
  id: 'del-001',
  event_id: 'evt-001-generation',
  event_type: 'generation.completed',
  resource_id: 'run-uuid-1111',
  target_url: 'https://siem.local/webhooks',
  attempt_count: 1,
  delivery_status: 'DELIVERED',
  last_http_status: 200,
  last_error: null,
  created_at: '2026-11-06T12:00:00Z',
  last_attempt_at: '2026-11-06T12:00:01Z',
  delivered_at: '2026-11-06T12:00:01Z',
};

const mockDeliveryRuleReady: WebhookDeliveryResponse = {
  id: 'del-002',
  event_id: 'evt-002-rule',
  event_type: 'rule.ready',
  resource_id: 'rule-uuid-2222',
  target_url: 'https://siem.local/webhooks',
  attempt_count: 1,
  delivery_status: 'DELIVERED',
  last_http_status: 204,
  last_error: null,
  created_at: '2026-11-06T12:05:00Z',
  last_attempt_at: '2026-11-06T12:05:01Z',
  delivered_at: '2026-11-06T12:05:01Z',
};

const mockDeliveryReplay: WebhookDeliveryResponse = {
  id: 'del-003',
  event_id: 'evt-003-replay',
  event_type: 'replay.completed',
  resource_id: 'replay-uuid-3333',
  target_url: 'https://siem.local/webhooks',
  attempt_count: 3,
  delivery_status: 'FAILED',
  last_http_status: 502,
  last_error: 'Bad Gateway from SIEM endpoint',
  created_at: '2026-11-06T12:10:00Z',
  last_attempt_at: '2026-11-06T12:12:00Z',
  delivered_at: null,
};

const mockDeliveryEval: WebhookDeliveryResponse = {
  id: 'del-004',
  event_id: 'evt-004-eval',
  event_type: 'evaluation.completed',
  resource_id: 'eval-uuid-4444',
  target_url: 'https://siem.local/webhooks',
  attempt_count: 0,
  delivery_status: 'DISABLED',
  last_http_status: null,
  last_error: null,
  created_at: '2026-11-06T12:15:00Z',
  last_attempt_at: null,
  delivered_at: null,
};

const mockDeliveryListResponse: WebhookDeliveryListResponse = {
  items: [
    mockDeliveryGenCompleted,
    mockDeliveryRuleReady,
    mockDeliveryReplay,
    mockDeliveryEval,
  ],
  total: 4,
  limit: 100,
  offset: 0,
};

describe('ActivityFeedView (APP-5.5 /activity)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/activity', component: ActivityFeedView },
        { path: '/generation-runs', component: { template: '<div>Generation Runs</div>' } },
        { path: '/generation-runs/:runId', component: { template: '<div>Run Detail</div>' } },
        { path: '/rules', component: { template: '<div>Rules</div>' } },
        { path: '/rules/:ruleId', component: { template: '<div>Rule Detail</div>' } },
        { path: '/evaluation', component: { template: '<div>Evaluation</div>' } },
        { path: '/webhooks', component: { template: '<div>Webhooks</div>' } },
      ],
    });
    vi.spyOn(webhookService, 'list').mockResolvedValue(mockDeliveryListResponse);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function mountView() {
    return mount(ActivityFeedView, {
      global: {
        plugins: [router],
        stubs: {
          PageHero: {
            template: '<header class="page-hero-stub"><slot /><slot name="actions" /><slot name="metadata" /></header>',
          },
        },
      },
    });
  }

  it('1. calls webhookService.list on mount', async () => {
    mountView();
    await flushPromises();
    expect(webhookService.list).toHaveBeenCalledWith({ limit: 100, offset: 0 });
  });

  it('2. renders real event_type', async () => {
    const wrapper = mountView();
    await flushPromises();
    expect(wrapper.text()).toContain('generation.completed');
    expect(wrapper.text()).toContain('rule.ready');
  });

  it('3. renders resource_id', async () => {
    const wrapper = mountView();
    await flushPromises();
    expect(wrapper.text()).toContain('run-uuid-1111');
    expect(wrapper.text()).toContain('rule-uuid-2222');
  });

  it('4. status renders with status badge', async () => {
    const wrapper = mountView();
    await flushPromises();
    expect(wrapper.text()).toMatch(/Delivered/i);
    expect(wrapper.text()).toMatch(/Failed/i);
    expect(wrapper.text()).toMatch(/Disabled/i);
  });

  it('5. HTTP null renders as —', async () => {
    const store = useActivityStore();
    store.items = [mockDeliveryEval];
    store.selectedItem = mockDeliveryEval;
    const wrapper = mountView();
    await flushPromises();

    // In inspector when selected
    const inspectorText = wrapper.find('.activity-inspector-column').text();
    expect(inspectorText).toContain('—');
  });

  it('6. attempt count renders in inspector', async () => {
    const store = useActivityStore();
    store.items = [mockDeliveryReplay];
    store.selectedItem = mockDeliveryReplay;
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.find('.activity-inspector-column').text()).toContain('3');
  });

  it('7. category client filter works for Generation, Rule Ready, Replay, Evaluation', async () => {
    const wrapper = mountView();
    await flushPromises();
    const store = useActivityStore();

    store.setCategory('GENERATION');
    await wrapper.vm.$nextTick();
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].event_type).toBe('generation.completed');

    store.setCategory('RULE_READY');
    await wrapper.vm.$nextTick();
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].event_type).toBe('rule.ready');

    store.setCategory('REPLAY');
    await wrapper.vm.$nextTick();
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].event_type).toBe('replay.completed');

    store.setCategory('EVALUATION');
    await wrapper.vm.$nextTick();
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].event_type).toBe('evaluation.completed');

    store.setCategory('ALL');
    await wrapper.vm.$nextTick();
    expect(store.filteredItems.length).toBe(4);
  });

  it('8. delivery-status filter filters items', async () => {
    const wrapper = mountView();
    await flushPromises();
    const store = useActivityStore();

    store.deliveryStatusFilter = 'FAILED';
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].delivery_status).toBe('FAILED');
  });

  it('9. event type filter filters items', async () => {
    const wrapper = mountView();
    await flushPromises();
    const store = useActivityStore();

    store.eventTypeFilter = 'rule.ready';
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].event_type).toBe('rule.ready');
  });

  it('10. client search by event ID', async () => {
    const wrapper = mountView();
    await flushPromises();
    const store = useActivityStore();

    store.setSearch('evt-003');
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].event_id).toBe('evt-003-replay');
  });

  it('11. client search by resource ID', async () => {
    const wrapper = mountView();
    await flushPromises();
    const store = useActivityStore();

    store.setSearch('rule-uuid-2222');
    expect(store.filteredItems.length).toBe(1);
    expect(store.filteredItems[0].resource_id).toBe('rule-uuid-2222');
  });

  it('12. selected detail inspector displays all authoritative fields', async () => {
    const wrapper = mountView();
    await flushPromises();

    const itemElements = wrapper.findAll('.activity-item');
    expect(itemElements.length).toBeGreaterThan(0);
    await itemElements[0].trigger('click');

    const inspector = wrapper.find('.activity-inspector-column');
    expect(inspector.text()).toContain('evt-001-generation');
    expect(inspector.text()).toContain('generation.completed');
    expect(inspector.text()).toContain('run-uuid-1111');
    expect(inspector.text()).toContain('Delivered');
    expect(inspector.text()).toContain('200');
    expect(inspector.text()).toContain('1');
  });

  it('13. generation event cross-link navigates to /generation-runs/:id', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const store = useActivityStore();
    store.items = [mockDeliveryGenCompleted];
    store.selectedItem = mockDeliveryGenCompleted;

    const wrapper = mountView();
    await flushPromises();

    const linkBtn = wrapper.find('.resource-link-btn');
    expect(linkBtn.exists()).toBe(true);
    await linkBtn.trigger('click');

    expect(pushSpy).toHaveBeenCalledWith('/generation-runs/run-uuid-1111');
  });

  it('14. rule.ready cross-link navigates to /rules/:id', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const store = useActivityStore();
    store.items = [mockDeliveryRuleReady];
    store.selectedItem = mockDeliveryRuleReady;

    const wrapper = mountView();
    await flushPromises();

    const linkBtn = wrapper.find('.resource-link-btn');
    await linkBtn.trigger('click');

    expect(pushSpy).toHaveBeenCalledWith('/rules/rule-uuid-2222');
  });

  it('15. replay/evaluation route handling navigates to /evaluation', async () => {
    const pushSpy = vi.spyOn(router, 'push');
    const store = useActivityStore();
    store.items = [mockDeliveryReplay];
    store.selectedItem = mockDeliveryReplay;

    const wrapper = mountView();
    await flushPromises();

    const linkBtn = wrapper.find('.resource-link-btn');
    await linkBtn.trigger('click');

    expect(pushSpy).toHaveBeenCalledWith('/evaluation');
  });

  it('16. renders loading state skeleton when loading', async () => {
    vi.spyOn(webhookService, 'list').mockImplementationOnce(() => new Promise(() => {}));
    const wrapper = mountView();
    const store = useActivityStore();
    store.loading = true;
    store.items = [];
    await wrapper.vm.$nextTick();

    expect(wrapper.find('.loading-state').exists()).toBe(true);
  });

  it('17. renders empty state when no records exist', async () => {
    vi.spyOn(webhookService, 'list').mockResolvedValueOnce({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('No operational lifecycle activity recorded yet.');
  });

  it('18. renders ErrorPanel on API error', async () => {
    vi.spyOn(webhookService, 'list').mockRejectedValueOnce(new Error('Network error'));
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Failed to Load Activity Feed');
    expect(wrapper.text()).toContain('Network error');
  });

  it('19. retry triggers explicit refresh', async () => {
    vi.spyOn(webhookService, 'list')
      .mockRejectedValueOnce(new Error('Transient failure'))
      .mockResolvedValueOnce(mockDeliveryListResponse);

    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Transient failure');

    const refreshBtn = wrapper.find('button[aria-label="Refresh Feed"]');
    await refreshBtn.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('generation.completed');
  });

  it('20. enforces no notification semantics (no read/unread state)', () => {
    const store = useActivityStore();
    expect((store as any).unreadCount).toBeUndefined();
    expect((store as any).notifications).toBeUndefined();
  });

  it('21. enforces no unread badge in DOM', async () => {
    const wrapper = mountView();
    await flushPromises();
    expect(wrapper.find('.unread-badge').exists()).toBe(false);
    expect(wrapper.find('[data-unread]').exists()).toBe(false);
  });

  it('22. enforces no mark-as-read button or action', async () => {
    const wrapper = mountView();
    await flushPromises();
    expect(wrapper.text()).not.toContain('Mark as read');
    expect(wrapper.text()).not.toContain('Mark all as read');
  });

  it('23. enforces no polling (no setInterval)', async () => {
    const intervalSpy = vi.spyOn(window, 'setInterval');
    mountView();
    await flushPromises();
    expect(intervalSpy).not.toHaveBeenCalled();
  });

  it('24. enforces no SSE (EventSource not instantiated)', async () => {
    const eventSourceSpy = vi.fn();
    (window as any).EventSource = eventSourceSpy;
    mountView();
    await flushPromises();
    expect(eventSourceSpy).not.toHaveBeenCalled();
  });

  it('25. enforces no WebSocket connection', async () => {
    const wsSpy = vi.fn();
    (window as any).WebSocket = wsSpy;
    mountView();
    await flushPromises();
    expect(wsSpy).not.toHaveBeenCalled();
  });

  it('26. displays PRQ-API-01 CONTRACT-BLOCKED notice with scientific rationale', async () => {
    const wrapper = mountView();
    await flushPromises();

    const notice = wrapper.find('[data-testid="prq-api-01-notice"]');
    expect(notice.exists()).toBe(true);
    expect(notice.text()).toContain('PRQ-API-01: NOT_IMPLEMENTED_PREREQUISITE');

    const statusBadge = wrapper.find('[data-testid="prq-api-01-status"]');
    expect(statusBadge.exists()).toBe(true);
    expect(statusBadge.text()).toContain('CONTRACT-BLOCKED');
  });

  it('27. displays supported ledgers cross-navigation links', async () => {
    const wrapper = mountView();
    await flushPromises();

    const nav = wrapper.find('[data-testid="supported-ledgers-nav"]');
    expect(nav.exists()).toBe(true);

    const links = nav.findAll('a');
    const hrefs = links.map((l) => l.attributes('href'));
    expect(hrefs).toContain('/generation-runs');
    expect(hrefs).toContain('/rules');
    expect(hrefs).toContain('/evaluation');
    expect(hrefs).toContain('/webhooks');
  });

  it('28. segregates source-specific webhook audit ledger with clear labeling', async () => {
    const wrapper = mountView();
    await flushPromises();

    const ledger = wrapper.find('[data-testid="source-specific-ledger"]');
    expect(ledger.exists()).toBe(true);
    expect(ledger.text()).toContain('Source-Specific Audit: Outbound Webhook Delivery Records');
    expect(ledger.text()).toContain('GET /api/v1/webhook-deliveries');
  });

  it('29. does not display fabricated fallback KPI trends or fake counts', async () => {
    const wrapper = mountView();
    await flushPromises();

    // Ensure no fake "+2 new" or hardcoded fallback counts like "7"
    expect(wrapper.text()).not.toContain('+2 new');
    expect(wrapper.text()).not.toContain('delta=');
  });

  it('30. calculates totalHttpAttempts by summing recorded attempt_count across sample, handling multi-attempt and zero/null attempts', async () => {
    const store = useActivityStore();
    mountView();
    await flushPromises();

    // Mock records have attempts: del-001=1, del-002=1, del-003=3, del-004=0 -> sum = 5
    expect(store.totalHttpAttempts).toBe(5);

    // Test with null/undefined and multi-attempt records
    store.items = [
      { ...store.items[0], attempt_count: 5 },
      { ...store.items[1], attempt_count: 0 },
      { ...store.items[2], attempt_count: (null as any) },
      { ...store.items[3], attempt_count: 2 },
    ];
    // sum = 5 + 0 + 0 + 2 = 7
    expect(store.totalHttpAttempts).toBe(7);
  });

  it('31. calculates deliveriesAttemptedCount measuring records with attempt_count > 0', async () => {
    const store = useActivityStore();
    mountView();
    await flushPromises();

    // Out of 4 mock records, del-001 (1), del-002 (1), del-003 (3) have attempt > 0. del-004 has 0.
    expect(store.deliveriesAttemptedCount).toBe(3);
  });

  it('32. keeps transportDeliveredCount strictly separate from ruleReadyEventCount', async () => {
    const store = useActivityStore();
    mountView();
    await flushPromises();

    // del-001 (generation.completed, DELIVERED), del-002 (rule.ready, DELIVERED), del-003 (FAILED), del-004 (DISABLED)
    // Transport delivered = 2
    expect(store.transportDeliveredCount).toBe(2);
    // Rule ready events = 1
    expect(store.ruleReadyEventCount).toBe(1);
    // Must NOT be combined into one hybrid count
    expect(store.transportDeliveredCount).not.toBe(store.ruleReadyEventCount);
  });

  it('33. displays semantic KPI cards with source-specific scope and exact values in DOM', async () => {
    const wrapper = mountView();
    await flushPromises();

    const loadedCard = wrapper.find('[data-testid="kpi-loaded-records"]');
    expect(loadedCard.exists()).toBe(true);
    expect(loadedCard.text()).toContain('4');

    const httpAttemptsCard = wrapper.find('[data-testid="kpi-http-attempts"]');
    expect(httpAttemptsCard.exists()).toBe(true);
    expect(httpAttemptsCard.text()).toContain('5'); // Sum of attempts: 1 + 1 + 3 + 0 = 5

    const attemptedCard = wrapper.find('[data-testid="kpi-deliveries-attempted"]');
    expect(attemptedCard.exists()).toBe(true);
    expect(attemptedCard.text()).toContain('3'); // 3 records with attempt_count > 0

    const failuresCard = wrapper.find('[data-testid="kpi-delivery-failures"]');
    expect(failuresCard.exists()).toBe(true);
    expect(failuresCard.text()).toContain('1'); // del-003 failed
  });
});
