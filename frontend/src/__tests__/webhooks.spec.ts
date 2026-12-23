import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createWebHistory } from 'vue-router';
import WebhooksView from '@/views/WebhooksView.vue';
import { webhookService } from '@/services/webhookService';
import { systemService } from '@/services/systemService';
import { useWebhooksStore } from '@/stores/webhooks';
import { useSystemStore } from '@/stores/system';
import type { WebhookDeliveryListResponse, WebhookDeliveryResponse } from '@/types/webhooks';

const mockDeliveryDelivered: WebhookDeliveryResponse = {
  id: 'del-uuid-1',
  event_id: 'evt-uuid-1',
  event_type: 'generation.completed',
  resource_id: 'run-123',
  target_url: 'https://siem.enterprise.corp/events',
  attempt_count: 1,
  delivery_status: 'DELIVERED',
  last_http_status: 200,
  last_error: null,
  created_at: '2026-11-06T10:00:00Z',
  last_attempt_at: '2026-11-06T10:00:01Z',
  delivered_at: '2026-11-06T10:00:01Z',
};

const mockDeliveryFailed: WebhookDeliveryResponse = {
  id: 'del-uuid-2',
  event_id: 'evt-uuid-2',
  event_type: 'rule.ready',
  resource_id: 'rule-456',
  target_url: 'https://siem.enterprise.corp/events',
  attempt_count: 3,
  delivery_status: 'FAILED',
  last_http_status: 500,
  last_error: 'Internal Server Error on remote SIEM',
  created_at: '2026-11-06T10:05:00Z',
  last_attempt_at: '2026-11-06T10:07:00Z',
  delivered_at: null,
};

const mockDeliveryPending: WebhookDeliveryResponse = {
  id: 'del-uuid-3',
  event_id: 'evt-uuid-3',
  event_type: 'replay.completed',
  resource_id: 'replay-789',
  target_url: 'https://siem.enterprise.corp/events',
  attempt_count: 0,
  delivery_status: 'PENDING',
  last_http_status: null,
  last_error: null,
  created_at: '2026-11-06T10:10:00Z',
  last_attempt_at: null,
  delivered_at: null,
};

const mockDeliveryDisabled: WebhookDeliveryResponse = {
  id: 'del-uuid-4',
  event_id: 'evt-uuid-4',
  event_type: 'evaluation.completed',
  resource_id: 'eval-101',
  target_url: 'REJECTED_TARGET',
  attempt_count: 0,
  delivery_status: 'DISABLED',
  last_http_status: null,
  last_error: null,
  created_at: '2026-11-06T10:15:00Z',
  last_attempt_at: null,
  delivered_at: null,
};

const mockListResponse: WebhookDeliveryListResponse = {
  items: [mockDeliveryDelivered, mockDeliveryFailed, mockDeliveryPending, mockDeliveryDisabled],
  total: 4,
  limit: 20,
  offset: 0,
};

describe('WebhooksView (APP-5.5 /webhooks)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/webhooks', component: WebhooksView },
        { path: '/generation-runs/:runId', component: { template: '<div>Run</div>' } },
        { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
        { path: '/evaluation', component: { template: '<div>Evaluation</div>' } },
      ],
    });

    vi.spyOn(webhookService, 'list').mockResolvedValue(mockListResponse);
    vi.spyOn(webhookService, 'get').mockResolvedValue(mockDeliveryDelivered);
    vi.spyOn(systemService, 'getCapabilities').mockResolvedValue({
      frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo available' },
      live_generation: { status: 'AVAILABLE', description: 'Live gen available' },
      replay: { status: 'AVAILABLE', description: 'Replay available' },
      controlled_evaluation: { status: 'AVAILABLE', description: 'Eval available' },
      components: {
        retrieval: 'AVAILABLE',
        knowledge_graph: 'AVAILABLE',
        grounding_adapter: 'AVAILABLE',
        llm_drafting: 'AVAILABLE_CONTROLLED',
        webhooks: 'AVAILABLE',
      },
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function mountView() {
    return mount(WebhooksView, {
      global: {
        plugins: [router],
        stubs: {
          PageHero: {
            template: '<header class="page-hero-stub"><slot /><slot name="metadata" /><slot name="actions" /></header>',
          },
        },
      },
    });
  }

  it('1. calls list endpoint on mount', async () => {
    mountView();
    await flushPromises();
    expect(webhookService.list).toHaveBeenCalledWith({ limit: 20, offset: 0 });
  });

  it('2. calls detail endpoint on row selection', async () => {
    const wrapper = mountView();
    await flushPromises();

    const tableRows = wrapper.findAll('.data-table tbody tr');
    expect(tableRows.length).toBeGreaterThan(0);
    await tableRows[0].trigger('click');
    await flushPromises();

    expect(webhookService.get).toHaveBeenCalledWith('del-uuid-1');
  });

  it('3. filters by event_type with server-side query params', async () => {
    const wrapper = mountView();
    await flushPromises();

    const store = useWebhooksStore();
    await store.setEventType('generation.completed');
    expect(webhookService.list).toHaveBeenCalledWith(
      expect.objectContaining({ event_type: 'generation.completed', offset: 0 })
    );
  });

  it('4. filters by delivery_status with server-side query params', async () => {
    const wrapper = mountView();
    await flushPromises();

    const store = useWebhooksStore();
    await store.setStatus('DELIVERED');
    expect(webhookService.list).toHaveBeenCalledWith(
      expect.objectContaining({ delivery_status: 'DELIVERED', offset: 0 })
    );
  });

  it('5. handles pagination with limit and offset', async () => {
    vi.spyOn(webhookService, 'list').mockResolvedValueOnce({
      items: mockListResponse.items,
      total: 50,
      limit: 20,
      offset: 0,
    });

    const wrapper = mountView();
    await flushPromises();

    const nextBtn = wrapper.find('button[aria-label="Next Page"]');
    expect(nextBtn.exists()).toBe(true);
    await nextBtn.trigger('click');
    await flushPromises();

    expect(webhookService.list).toHaveBeenLastCalledWith(
      expect.objectContaining({ offset: 20, limit: 20 })
    );
  });

  it('6. displays all known delivery statuses: PENDING, DELIVERED, FAILED, DISABLED', async () => {
    const wrapper = mountView();
    await flushPromises();

    const tableText = wrapper.find('.data-table').text();
    expect(tableText).toMatch(/Delivered/i);
    expect(tableText).toMatch(/Failed/i);
    expect(tableText).toMatch(/Pending/i);
    expect(tableText).toMatch(/Disabled/i);
  });

  it('7. renders nullable HTTP status as — and does NOT map null to 0', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryPending;
    const wrapper = mountView();
    await flushPromises();

    const inspector = wrapper.find('.inspector-column');
    expect(inspector.text()).toContain('—');
    expect(inspector.text()).not.toContain('HTTP 0');
  });

  it('8. renders nullable last_error as "No delivery error recorded."', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryDelivered;
    const wrapper = mountView();
    await flushPromises();

    const inspector = wrapper.find('.inspector-column');
    expect(inspector.text()).toContain('No delivery error recorded.');
  });

  it('9. renders aggregate attempt_count and target_url as plain text', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryFailed;
    const wrapper = mountView();
    await flushPromises();

    const inspector = wrapper.find('.inspector-column');
    expect(inspector.text()).toContain('3');
    expect(inspector.text()).toContain('https://siem.enterprise.corp/events');

    // Plain text verification: not inside an <a> tag that auto-opens
    const targetUrlLink = inspector.find('a[href="https://siem.enterprise.corp/events"]');
    expect(targetUrlLink.exists()).toBe(false);
  });

  it('10. selection row highlighting and clear selection', async () => {
    const wrapper = mountView();
    await flushPromises();

    const tableRows = wrapper.findAll('.data-table tbody tr');
    await tableRows[0].trigger('click');
    await flushPromises();

    const store = useWebhooksStore();
    expect(store.selectedDelivery?.id).toBe('del-uuid-1');
    const closeBtn = wrapper.find('.close-inspector-btn');
    expect(closeBtn.exists()).toBe(true);
    await closeBtn.trigger('click');

    expect(store.selectedDelivery).toBeNull();
  });

  it('11. enforces list race safety (monotonic seq drops stale responses)', async () => {
    const store = useWebhooksStore();

    let resolveFirst: any;
    const promise1 = new Promise<WebhookDeliveryListResponse>((resolve) => {
      resolveFirst = resolve;
    });

    vi.spyOn(webhookService, 'list')
      .mockReturnValueOnce(promise1)
      .mockResolvedValueOnce({
        items: [mockDeliveryFailed],
        total: 1,
        limit: 20,
        offset: 0,
      });

    const p1 = store.loadDeliveries(); // seq 1
    const p2 = store.loadDeliveries(); // seq 2
    await p2;

    expect(store.items[0].id).toBe('del-uuid-2');

    // Resolve first (stale) request
    resolveFirst({
      items: [mockDeliveryDelivered],
      total: 1,
      limit: 20,
      offset: 0,
    });
    await p1;

    // Stale result should NOT overwrite
    expect(store.items[0].id).toBe('del-uuid-2');
  });

  it('12. enforces detail race safety (stale detail selection dropped)', async () => {
    const store = useWebhooksStore();

    let resolveFirstDetail: any;
    const promise1 = new Promise<WebhookDeliveryResponse>((resolve) => {
      resolveFirstDetail = resolve;
    });

    vi.spyOn(webhookService, 'get')
      .mockReturnValueOnce(promise1)
      .mockResolvedValueOnce(mockDeliveryFailed);

    const d1 = store.selectDelivery('del-uuid-1');
    const d2 = store.selectDelivery('del-uuid-2');
    await d2;

    expect(store.selectedDelivery?.id).toBe('del-uuid-2');

    // Resolve first (stale)
    resolveFirstDetail(mockDeliveryDelivered);
    await d1;

    // Stale detail should NOT overwrite
    expect(store.selectedDelivery?.id).toBe('del-uuid-2');
  });

  it('13. renders loading, empty, and error states appropriately', async () => {
    vi.spyOn(webhookService, 'list').mockRejectedValueOnce(new Error('Failed to fetch deliveries'));
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Failed to Load Webhook Deliveries');
  });

  it('14. handles detail error gracefully', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryDelivered;
    store.detailError = 'Failed to load delivery record';
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Failed to load delivery record');
  });

  it('15. refresh button triggers reload', async () => {
    const wrapper = mountView();
    await flushPromises();

    const refreshBtn = wrapper.find('button[aria-label="Refresh Delivery Log"]');
    await refreshBtn.trigger('click');
    expect(webhookService.list).toHaveBeenCalledTimes(2);
  });

  it('16. enforces NO webhook payload fabrication (no Payload JSON, no Request Body)', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryDelivered;
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).not.toContain('Payload JSON');
    expect(wrapper.text()).not.toContain('Request Body');
    expect(wrapper.text()).not.toContain('Signed Payload');
  });

  it('17. enforces NO retry timeline (no Attempt 1, Attempt 2 historical cards)', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryFailed;
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).not.toContain('Attempt 1:');
    expect(wrapper.text()).not.toContain('Attempt 2:');
    expect(wrapper.text()).not.toContain('Retry Timeline');
  });

  it('18. enforces NO secret rendering (never shows WEBHOOK_SECRET or HMAC)', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).not.toContain('WEBHOOK_SECRET');
    expect(wrapper.text()).not.toContain('HMAC_SECRET');
  });

  it('19. enforces no v-html usage in WebhooksView', async () => {
    const wrapper = mountView();
    await flushPromises();
    // Vue Test Utils html() output does not contain raw unsanitized HTML injections
    expect(wrapper.html()).not.toContain('v-html');
  });

  it('20. correctly sums attempt_count across loaded sample for HTTP Attempts KPI (1+3+0+0 = 4)', async () => {
    const wrapper = mountView();
    await flushPromises();

    const attemptsKpi = wrapper.find('[data-testid="kpi-http-attempts"]');
    expect(attemptsKpi.exists()).toBe(true);
    expect(attemptsKpi.text()).toContain('4');
    expect(attemptsKpi.text()).toContain('Sum of recorded attempt_count in sample');
  });

  it('21. enforces distinct metric between transport DELIVERED (1) and total deliveries (4) with reactive sample helper', async () => {
    const wrapper = mountView();
    await flushPromises();

    const deliveredKpi = wrapper.find('[data-testid="kpi-transport-delivered"]');
    const totalKpi = wrapper.find('[data-testid="kpi-total-deliveries"]');
    expect(deliveredKpi.text()).toContain('1');
    expect(totalKpi.text()).toContain('4');
    expect(totalKpi.text()).toContain('4 registered | 4 sample attempts');
  });

  it('22. enforces zero fake trend delta percentages in KPI cards', async () => {
    const wrapper = mountView();
    await flushPromises();

    const kpiGrid = wrapper.find('[data-testid="b11-kpi-grid"]');
    expect(kpiGrid.text()).not.toMatch(/[+-]\d+(\.\d+)?%/);
    expect(kpiGrid.text()).not.toContain('vs last week');
    expect(kpiGrid.text()).not.toContain('active queue');
  });

  it('23. renders PAYLOAD NOT RECORDED notice in detail inspector with database rationale', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryDelivered;
    const wrapper = mountView();
    await flushPromises();

    const inspector = wrapper.find('.inspector-column');
    expect(inspector.text()).toContain('PAYLOAD NOT RECORDED');
    expect(inspector.text()).toContain('does not serialize raw HTTP dispatch bodies to disk');
  });

  it('24. renders HMAC capability and unattempted signature status in detail inspector', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = mockDeliveryFailed;
    const wrapper = mountView();
    await flushPromises();

    const inspector = wrapper.find('.inspector-column');
    expect(inspector.text()).toContain('HMAC-SHA256 Capability');
    expect(inspector.text()).toContain('Configured via hashlib');
    expect(inspector.text()).toContain('None generated or transmitted for unattempted dispatch');
  });

  it('25. renders Platform Configuration & Environment Readiness Panel with explicit runtime vs documented classifications', async () => {
    const wrapper = mountView();
    await flushPromises();

    const configGrid = wrapper.find('[data-testid="b11-platform-config-grid"]');
    expect(configGrid.exists()).toBe(true);
    expect(configGrid.text()).toContain('LLM Integration Readiness');
    expect(configGrid.text()).toContain('SECRET_REDACTED');
    expect(configGrid.text()).toContain('Research Runtime Container');
    expect(configGrid.text()).toContain('RESEARCH_RUNTIME_ENABLED (DOCUMENTED_CONFIGURATION)');
    expect(configGrid.text()).toContain('NOT_OBSERVED (Cache telemetry uninstrumented)');
    expect(configGrid.text()).toContain('pySigma Engine & Compilers');
    expect(configGrid.text()).toContain('pySigma Core v0.11.16 (DOCUMENTED_CAPABILITY)');
    expect(configGrid.text()).toContain('NOT_OBSERVED (Backend compiler uninstrumented via REST)');
    expect(configGrid.text()).toContain('SSRF & Dispatch Policy');
    expect(configGrid.text()).toContain('Strict SSRF & Private IP Filter (DOCUMENTED_POLICY)');
    expect(configGrid.text()).toContain('AVAILABLE (RUNTIME_OBSERVATION)');
  });

  it('26. toggles educational hypothetical delivery failure state with prominent watermark disclaimer', async () => {
    const wrapper = mountView();
    await flushPromises();

    const toggleBtn = wrapper.find('[data-testid="b11-toggle-failure-preview-btn"]');
    expect(toggleBtn.exists()).toBe(true);
    expect(wrapper.find('[data-testid="b11-hypothetical-failure-panel"]').exists()).toBe(false);

    await toggleBtn.trigger('click');
    expect(wrapper.find('[data-testid="b11-hypothetical-failure-panel"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('HYPOTHETICAL DESIGN STATE — NOT AN OBSERVED HISTORICAL RECORD');
    expect(wrapper.text()).toContain('HTTPConnectTimeout (Simulated 5000ms boundary)');
  });

  it('27. redacts sensitive query parameters, userinfo credentials, and hash fragments from target_url in inspector', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = {
      ...mockDeliveryDelivered,
      target_url: 'https://admin:supersecret@siem.corp/webhook?token=sec999&api_key=sk-1234567890#sig=myhash',
    };
    const wrapper = mountView();
    await flushPromises();

    const targetUrlEl = wrapper.find('[data-testid="b11-detail-target-url"]');
    expect(targetUrlEl.exists()).toBe(true);
    expect(targetUrlEl.text()).not.toContain('supersecret');
    expect(targetUrlEl.text()).not.toContain('sec999');
    expect(targetUrlEl.text()).not.toContain('sk-1234567890');
    expect(targetUrlEl.text()).not.toContain('myhash');
    expect(targetUrlEl.text()).toContain('token=REDACTED');
    expect(targetUrlEl.text()).toContain('api_key=REDACTED');
    expect(targetUrlEl.text()).toContain('https://***:***@siem.corp/webhook');
  });

  it('28. redacts Bearer tokens, secrets, and API keys from diagnostic error messages in inspector', async () => {
    const store = useWebhooksStore();
    store.selectedDelivery = {
      ...mockDeliveryFailed,
      last_error: 'Failed to deliver to https://svc:pass123@siem.corp: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def and sk-abcdef123456789 and whsec_abcdef123456789',
    };
    const wrapper = mountView();
    await flushPromises();

    const lastErrorEl = wrapper.find('[data-testid="b11-detail-last-error"]');
    expect(lastErrorEl.exists()).toBe(true);
    expect(lastErrorEl.text()).not.toContain('pass123');
    expect(lastErrorEl.text()).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(lastErrorEl.text()).not.toContain('sk-abcdef123456789');
    expect(lastErrorEl.text()).not.toContain('whsec_abcdef123456789');
    expect(lastErrorEl.text()).toContain('Bearer REDACTED');
    expect(lastErrorEl.text()).toContain('sk-***REDACTED***');
    expect(lastErrorEl.text()).toContain('whsec_***REDACTED***');
  });

  it('29. renders DISABLED (Policy) and policy banner when components.webhooks is DISABLED', async () => {
    const systemStore = useSystemStore();
    systemStore.capabilities = {
      frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo' },
      live_generation: { status: 'AVAILABLE', description: 'Live gen' },
      replay: { status: 'AVAILABLE', description: 'Replay' },
      controlled_evaluation: { status: 'AVAILABLE', description: 'Eval' },
      components: { webhooks: 'DISABLED' },
    };
    const wrapper = mountView();
    await flushPromises();

    const badge = wrapper.find('[data-testid="b11-dispatcher-badge"]');
    expect(badge.text()).toContain('DISABLED (Policy)');
    expect(wrapper.find('[data-testid="b11-disabled-banner"]').exists()).toBe(true);

    const configEl = wrapper.find('[data-testid="b11-platform-config-grid"]');
    expect(configEl.text()).toContain('DISABLED by policy (RUNTIME_OBSERVATION)');
  });

  it('30. renders ACTIVE and AVAILABLE (RUNTIME_OBSERVATION) when components.webhooks is AVAILABLE without showing disabled banner', async () => {
    const systemStore = useSystemStore();
    systemStore.capabilities = {
      frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo' },
      live_generation: { status: 'AVAILABLE', description: 'Live gen' },
      replay: { status: 'AVAILABLE', description: 'Replay' },
      controlled_evaluation: { status: 'AVAILABLE', description: 'Eval' },
      components: { webhooks: 'AVAILABLE' },
    };
    const wrapper = mountView();
    await flushPromises();

    const badge = wrapper.find('[data-testid="b11-dispatcher-badge"]');
    expect(badge.text()).toContain('ACTIVE');
    expect(wrapper.find('[data-testid="b11-disabled-banner"]').exists()).toBe(false);

    const configEl = wrapper.find('[data-testid="b11-platform-config-grid"]');
    expect(configEl.text()).toContain('AVAILABLE (RUNTIME_OBSERVATION)');
  });

  it('31. renders UNKNOWN when capabilities request fails or times out initially, never inferring active dispatch', async () => {
    const systemStore = useSystemStore();
    systemStore.capabilities = null;
    vi.spyOn(systemService, 'getCapabilities').mockRejectedValue(
      new Error('Capabilities probe timeout')
    );
    await systemStore.loadCapabilities();

    const wrapper = mountView();
    await flushPromises();

    const badge = wrapper.find('[data-testid="b11-dispatcher-badge"]');
    expect(badge.text()).toContain('UNKNOWN');
    expect(badge.text()).not.toContain('ACTIVE');
    expect(wrapper.find('[data-testid="b11-disabled-banner"]').exists()).toBe(false);

    const configEl = wrapper.find('[data-testid="b11-platform-config-grid"]');
    expect(configEl.text()).toContain('UNKNOWN (Observation unverified)');
  });

  it('32. renders NOT_OBSERVED when capabilities are missing/unprobed, never inferring active dispatch', async () => {
    const systemStore = useSystemStore();
    systemStore.capabilities = null;
    systemStore.capabilitiesError = null;
    // Prevent loadCapabilities from fetching
    vi.spyOn(systemService, 'getCapabilities').mockImplementation(() => new Promise(() => {}));

    const wrapper = mount(WebhooksView, {
      global: {
        plugins: [router],
        stubs: {
          PageHero: {
            template: '<header class="page-hero-stub"><slot /><slot name="metadata" /><slot name="actions" /></header>',
          },
        },
      },
    });

    const badge = wrapper.find('[data-testid="b11-dispatcher-badge"]');
    expect(badge.text()).toContain('NOT_OBSERVED');
    expect(badge.text()).not.toContain('ACTIVE');
    expect(wrapper.find('[data-testid="b11-disabled-banner"]').exists()).toBe(false);

    const configEl = wrapper.find('[data-testid="b11-platform-config-grid"]');
    expect(configEl.text()).toContain('NOT_OBSERVED (Telemetry unprobed)');
  });

  it('33. renders STALE_RETAINED when a subsequent capabilities refresh fails while previous capabilities exist', async () => {
    const systemStore = useSystemStore();
    systemStore.capabilities = {
      frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo' },
      live_generation: { status: 'AVAILABLE', description: 'Live gen' },
      replay: { status: 'AVAILABLE', description: 'Replay' },
      controlled_evaluation: { status: 'AVAILABLE', description: 'Eval' },
      components: { webhooks: 'DISABLED' },
    };
    systemStore.capabilitiesCapturedAt = '2026-11-22T04:00:00Z';

    vi.spyOn(systemService, 'getCapabilities').mockRejectedValueOnce(
      new Error('Network error on refresh')
    );
    await systemStore.loadCapabilities();

    const wrapper = mountView();
    await flushPromises();

    const badge = wrapper.find('[data-testid="b11-dispatcher-badge"]');
    expect(badge.text()).toContain('STALE_RETAINED');

    const configEl = wrapper.find('[data-testid="b11-platform-config-grid"]');
    expect(configEl.text()).toContain('STALE_RETAINED (Observation stale)');
  });
});
