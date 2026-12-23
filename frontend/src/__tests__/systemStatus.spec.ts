import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import SystemStatusView from '@/views/SystemStatusView.vue';
import { systemService } from '@/services/systemService';
import { useSystemStore } from '@/stores/system';
import { ApiError } from '@/api/client';
import type { CapabilitiesResponse, HealthResponse } from '@/types/system';

const mockHealthResponse: HealthResponse = {
  status: 'HEALTHY',
  application: 'Grounded CTI Detection Engineering Demonstrator',
  api_version: 'v1',
  research_checkpoint: 'f38dd00-custom',
  app_checkpoint: '2ff3ad7-custom',
  database: 'CONNECTED',
  frozen_demo_available: true,
};

const mockCapabilitiesResponse: CapabilitiesResponse = {
  frozen_demo: {
    status: 'AVAILABLE',
    description: 'Historical research cases can be evaluated with zero external dependencies.',
  },
  live_generation: {
    status: 'AVAILABLE',
    description: 'Complete live generation pipeline is operational with controlled deterministic LLM drafting.',
  },
  replay: {
    status: 'AVAILABLE',
    description: 'Telemetry replay execution engine is operational against local telemetry fixtures.',
  },
  controlled_evaluation: {
    status: 'AVAILABLE',
    scope: 'authoritative frozen cases only',
    description: 'Scientific rule evaluation baseline against ground truth is operational.',
  },
  components: {
    retrieval: 'AVAILABLE',
    knowledge_graph: 'AVAILABLE',
    grounding_adapter: 'AVAILABLE',
    llm_drafting: 'AVAILABLE_CONTROLLED',
    webhooks: 'DISABLED',
  },
};

describe('SystemStatusView (APP-5.5 /system)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.spyOn(systemService, 'getHealth').mockResolvedValue(mockHealthResponse);
    vi.spyOn(systemService, 'getCapabilities').mockResolvedValue(mockCapabilitiesResponse);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function mountView() {
    return mount(SystemStatusView, {
      global: {
        stubs: {
          PageHero: {
            template: '<header class="page-hero-stub"><slot /><slot name="actions" /></header>',
          },
        },
      },
    });
  }

  it('1. calls health and capabilities endpoints on mount', async () => {
    mountView();
    await flushPromises();

    expect(systemService.getHealth).toHaveBeenCalledTimes(1);
    expect(systemService.getCapabilities).toHaveBeenCalledTimes(1);
  });

  it('2. renders HEALTHY status and CONNECTED database', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toMatch(/Healthy/i);
    expect(wrapper.text()).toContain('CONNECTED');
  });

  it('3. consumes exact returned checkpoints without hardcoding in runtime cells', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('f38dd00-custom');
    expect(wrapper.text()).toContain('2ff3ad7-custom');
    expect(wrapper.text()).toContain('Frozen research baseline');
    expect(wrapper.text()).toContain('Persistence/API baseline');
  });

  it('4. renders frozen_demo_available as AVAILABLE with helper', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Authoritative Benchmark Cases (Cases 01, 02, 03)');
  });

  it('5. renders all 4 top-level pipeline capabilities', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Frozen Demo');
    expect(wrapper.text()).toContain('Live Generation');
    expect(wrapper.text()).toContain('Telemetry Replay');
    expect(wrapper.text()).toContain('Controlled Evaluation');
    expect(wrapper.text()).toContain('authoritative frozen cases only');
  });

  it('6. renders all 5 component adapters: retrieval, KG, grounding, llm_drafting, webhooks', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('Hybrid Retrieval Engine');
    expect(wrapper.text()).toContain('CTI Knowledge Graph');
    expect(wrapper.text()).toContain('Telemetry Grounding Adapter');
    expect(wrapper.text()).toContain('LLM Drafting Provider');
    expect(wrapper.text()).toContain('Outbound SIEM Webhooks');
  });

  it('7. displays AVAILABLE_CONTROLLED with "Controlled Deterministic" label without labeling OpenAI', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('AVAILABLE_CONTROLLED');
    expect(wrapper.text()).toContain('Controlled Deterministic');
    expect(wrapper.text()).not.toContain('OpenAI');
    expect(wrapper.text()).not.toContain('Production LLM');
  });

  it('8. health error is isolated from capabilities (capabilities still render)', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(new Error('DB unreachable'));
    const wrapper = mountView();
    await flushPromises();

    // Health has error
    expect(wrapper.text()).toContain('Health Check Failed');
    expect(wrapper.text()).toContain('DB unreachable');

    // Capabilities still render
    expect(wrapper.text()).toContain('Core Pipeline Capabilities');
    expect(wrapper.text()).toContain('Live Generation');
    expect(wrapper.text()).toContain('Hybrid Retrieval Engine');
  });

  it('9. capabilities error is isolated from health (health panel still renders)', async () => {
    vi.spyOn(systemService, 'getCapabilities').mockRejectedValueOnce(new Error('Adapter probe timeout'));
    const wrapper = mountView();
    await flushPromises();

    // Capabilities has error
    expect(wrapper.text()).toContain('Capabilities Probe Failed');

    // Health panel still render
    expect(wrapper.text()).toContain('Grounded CTI Detection Engineering Demonstrator');
    expect(wrapper.text()).toMatch(/Healthy/i);
    expect(wrapper.text()).toContain('CONNECTED');
  });

  it('10. manual health probe CTA triggers refreshSystem() with Promise.allSettled', async () => {
    const wrapper = mountView();
    await flushPromises();

    const probeBtn = wrapper.find('button[aria-label="Run System Health Probe"]');
    expect(probeBtn.exists()).toBe(true);

    await probeBtn.trigger('click');
    expect(systemService.getHealth).toHaveBeenCalledTimes(2);
    expect(systemService.getCapabilities).toHaveBeenCalledTimes(2);
  });

  it('11. enforces no polling (no setInterval)', async () => {
    const intervalSpy = vi.spyOn(window, 'setInterval');
    mountView();
    await flushPromises();
    expect(intervalSpy).not.toHaveBeenCalled();
  });

  it('12. enforces no fake readiness percentage', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).not.toContain('% Ready');
    expect(wrapper.text()).not.toContain('% Complete');
    expect(wrapper.text()).not.toContain('100% Operational');
  });

  it('13. AC-A01/AC-A06: PageHero badges display em-dash when health probe fails and never fabricate f38dd00 or 2ff3ad7', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(new Error('Gateway offline'));
    const wrapper = mount(SystemStatusView, {
      global: {
        stubs: {
          PageHero: {
            template: '<header class="page-hero-stub"><slot /><slot name="actions" /><slot name="metadata" /></header>',
          },
        },
      },
    });
    await flushPromises();

    const heroBadges = wrapper.findAll('.hero-badge');
    expect(heroBadges.length).toBeGreaterThan(0);
    expect(wrapper.text()).not.toContain('f38dd00');
    expect(wrapper.text()).not.toContain('2ff3ad7');
    expect(wrapper.text()).toContain('—');
  });

  it('14. renders critical health alert banner when database is disconnected or health check fails', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(new Error('Database unavailable'));
    const wrapper = mountView();
    await flushPromises();

    const alertBanner = wrapper.find('[data-testid="b10-critical-alert"]');
    expect(alertBanner.exists()).toBe(true);
    expect(alertBanner.text()).toContain('CRITICAL HEALTH ALERT');
    expect(alertBanner.text()).toContain('Database unavailable');
  });

  it('15. renders temporal observation integrity chips (HOST_LIVE_OBSERVATION, endpoint, timestamp, freshness)', async () => {
    const wrapper = mountView();
    await flushPromises();

    const obsBar = wrapper.find('.matrix-observation-bar');
    expect(obsBar.exists()).toBe(true);
    expect(obsBar.text()).toContain('HOST_LIVE_OBSERVATION');
    expect(obsBar.text()).toContain('GET /api/v1/health');
    expect(obsBar.text()).toContain('FRESH_OBSERVATION');
  });

  it('16. renders STALE_RETAINED when a subsequent health refresh fails while preserving previous observation', async () => {
    const store = useSystemStore();
    store.health = mockHealthResponse;
    store.healthCapturedAt = '2026-11-22T04:00:00Z';

    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(new Error('Network timeout on refresh'));
    await store.loadHealth();

    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).toContain('STALE_RETAINED');
    expect(wrapper.text()).toContain('f38dd00-custom');
  });

  it('17. opens Technical Diagnostic Drawer on component row click, displaying telemetry invariants', async () => {
    const wrapper = mountView();
    await flushPromises();

    const compRow = wrapper.find('[data-testid="b10-comp-row-llm_drafting"]');
    expect(compRow.exists()).toBe(true);
    await compRow.trigger('click');
    await flushPromises();

    const drawer = wrapper.findComponent({ name: 'TechnicalDrawer' });
    expect(drawer.exists()).toBe(true);
    expect(drawer.props('isOpen')).toBe(true);
    expect(drawer.props('title')).toContain('LLM Drafting Provider');
    expect(document.body.textContent).toContain('Controlled Demonstrator (APP-5.4)');
    expect(document.body.textContent).toContain('CONTROLLED_LLM_ENABLED=true');
    expect(document.body.textContent).toContain('NOT_RECORDED (No Host Telemetry Source)');
  });

  it('18. redacts sensitive fields in diagnostic JSON and never exposes raw secrets', async () => {
    const store = useSystemStore();
    store.capabilities = {
      ...mockCapabilitiesResponse,
      components: {
        ...mockCapabilitiesResponse.components,
        apiKey: 'secret-key-12345',
        bearer_token: 'bearer-xyz',
      } as any,
    };
    const wrapper = mountView();
    await flushPromises();

    const compRow = wrapper.find('[data-testid="b10-comp-row-retrieval"]');
    await compRow.trigger('click');
    await flushPromises();

    expect(wrapper.text()).not.toContain('secret-key-12345');
    expect(wrapper.text()).not.toContain('bearer-xyz');
    expect(document.body.textContent).toContain('SECRET_REDACTED');
  });

  it('19. enforces no CPU, memory, uptime percentage, or SLA metrics in DOM', async () => {
    const wrapper = mountView();
    await flushPromises();

    expect(wrapper.text()).not.toMatch(/CPU Usage|CPU Load|Memory Usage|RAM Footprint|Uptime %|SLA Compliance/i);
  });

  it('20. handles partial dependency degradation truthfully without crashing', async () => {
    const store = useSystemStore();
    store.health = {
      ...mockHealthResponse,
      database: 'DISCONNECTED',
      status: 'DEGRADED',
    };
    const wrapper = mountView();
    await flushPromises();

    expect(store.connectivity).toBe('DEGRADED');
    expect(wrapper.text()).toContain('DEGRADED');
  });

  it('21. extracts dynamic gateway origin from getApiBaseUrl() and binds to hero badge', async () => {
    const store = useSystemStore();
    expect(store.gatewayOrigin).toBeDefined();
    expect(typeof store.gatewayOrigin).toBe('string');

    const wrapper = mount(SystemStatusView, {
      global: {
        stubs: {
          PageHero: {
            template: '<header class="page-hero-stub"><slot /><slot name="actions" /><slot name="metadata" /></header>',
          },
        },
      },
    });
    await flushPromises();

    const gatewayBadge = wrapper.find('[data-testid="b10-gateway-badge"]');
    expect(gatewayBadge.exists()).toBe(true);
    expect(gatewayBadge.text()).toContain(store.gatewayOrigin);
  });

  it('22. displays GATEWAY TIMEOUT without claiming HTTP 503 when probe times out', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(
      new ApiError(0, 'The request timed out after 30000ms', 'TIMEOUT')
    );
    const wrapper = mountView();
    await flushPromises();

    const alertBanner = wrapper.find('[data-testid="b10-critical-alert"]');
    expect(alertBanner.exists()).toBe(true);
    expect(alertBanner.text()).toContain('GATEWAY TIMEOUT: Health Probe Timed Out');
    expect(alertBanner.text()).not.toContain('HTTP 503');
    expect(alertBanner.text()).toContain('The request timed out');
  });

  it('23. displays SQLite Database Unavailable (HTTP 503) when backend responds with 503', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(
      new ApiError(503, 'Database unavailable: SQLite operational error', 'DATABASE_UNAVAILABLE')
    );
    const wrapper = mountView();
    await flushPromises();

    const alertBanner = wrapper.find('[data-testid="b10-critical-alert"]');
    expect(alertBanner.exists()).toBe(true);
    expect(alertBanner.text()).toContain('CRITICAL HEALTH ALERT: SQLite Database Unavailable (HTTP 503)');
    expect(alertBanner.text()).toContain('Database unavailable: SQLite operational error');
  });

  it('24. displays actual HTTP status code in alert banner for generic HTTP failures', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(
      new ApiError(502, 'Bad Gateway from upstream proxy', 'BAD_GATEWAY')
    );
    const wrapper = mountView();
    await flushPromises();

    const alertBanner = wrapper.find('[data-testid="b10-critical-alert"]');
    expect(alertBanner.exists()).toBe(true);
    expect(alertBanner.text()).toContain('HEALTH PROBE FAILED: HTTP 502 Response');
    expect(alertBanner.text()).not.toContain('HTTP 503');
  });

  it('25. displays SQLite Database Unavailable without HTTP 503 when database failure has no HTTP status code', async () => {
    vi.spyOn(systemService, 'getHealth').mockRejectedValueOnce(
      new Error('sqlite3.OperationalError: database is locked')
    );
    const wrapper = mountView();
    await flushPromises();

    const alertBanner = wrapper.find('[data-testid="b10-critical-alert"]');
    expect(alertBanner.exists()).toBe(true);
    expect(alertBanner.text()).toContain('CRITICAL HEALTH ALERT: SQLite Database Unavailable');
    expect(alertBanner.text()).not.toContain('HTTP 503');
    expect(alertBanner.text()).toContain('database is locked');
  });

  it('26. returns UNKNOWN for gatewayOrigin when configured URL cannot be resolved or is malformed', async () => {
    const store = useSystemStore();
    // Simulate import.meta.env returning malformed URL
    const originalEnv = import.meta.env.VITE_API_BASE_URL;
    try {
      (import.meta.env as any).VITE_API_BASE_URL = 'malformed-url-no-protocol';
      expect(store.gatewayOrigin).toBe('UNKNOWN');

      const wrapper = mount(SystemStatusView, {
        global: {
          stubs: {
            PageHero: {
              template: '<header class="page-hero-stub"><slot /><slot name="actions" /><slot name="metadata" /></header>',
            },
          },
        },
      });
      await flushPromises();

      const gatewayBadge = wrapper.find('[data-testid="b10-gateway-badge"]');
      expect(gatewayBadge.exists()).toBe(true);
      expect(gatewayBadge.text()).toContain('UNKNOWN');
    } finally {
      (import.meta.env as any).VITE_API_BASE_URL = originalEnv;
    }
  });
});
