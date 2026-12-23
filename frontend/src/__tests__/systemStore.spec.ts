import { describe, it, expect, beforeEach, vi } from 'vitest';
import { setActivePinia, createPinia } from 'pinia';
import { useSystemStore } from '@/stores/system';
import { api } from '@/api/client';

describe('Pinia System Store', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('initializes with disconnected state before health probe', () => {
    const store = useSystemStore();
    expect(store.health).toBeNull();
    expect(store.connectivity).toBe('DISCONNECTED');
    expect(store.researchCheckpoint).toBe('NOT_RECORDED');
    expect(store.appCheckpoint).toBe('—');
    expect(store.healthCapturedAt).toBeNull();
    expect(store.capabilitiesCapturedAt).toBeNull();
  });

  it('sets CONNECTED state when health probe returns healthy status', async () => {
    const mockHealth = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      research_checkpoint: 'f38dd00',
      app_checkpoint: '2ff3ad7',
      database: 'CONNECTED',
      frozen_demo_available: true,
    };

    vi.spyOn(api, 'get').mockResolvedValueOnce(mockHealth);

    const store = useSystemStore();
    await store.loadHealth();

    expect(store.health).toEqual(mockHealth);
    expect(store.connectivity).toBe('CONNECTED');
    expect(store.researchCheckpoint).toBe('f38dd00');
    expect(store.appCheckpoint).toBe('2ff3ad7');
    expect(store.healthError).toBeNull();
    expect(store.healthCapturedAt).not.toBeNull();
  });

  it('handles backend health failure gracefully without crashing', async () => {
    vi.spyOn(api, 'get').mockRejectedValueOnce(new Error('Network connection failed'));

    const store = useSystemStore();
    await store.loadHealth();

    expect(store.health).toBeNull();
    expect(store.connectivity).toBe('DISCONNECTED');
    expect(store.healthError).toBe('Network connection failed');
    expect(store.healthCapturedAt).toBeNull();
  });

  it('sets DEGRADED state when status is not HEALTHY', async () => {
    const degradedHealth = {
      status: 'DEGRADED',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      research_checkpoint: 'f38dd00',
      app_checkpoint: '2ff3ad7',
      database: 'DISCONNECTED',
      frozen_demo_available: false,
    };

    vi.spyOn(api, 'get').mockResolvedValueOnce(degradedHealth);

    const store = useSystemStore();
    await store.loadHealth();

    expect(store.connectivity).toBe('DEGRADED');
  });

  it('AC-A01: missing research_checkpoint in health payload returns NOT_RECORDED and never fabricates f38dd00', async () => {
    const healthWithoutCheckpoint = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      database: 'CONNECTED',
      frozen_demo_available: true,
    };

    vi.spyOn(api, 'get').mockResolvedValueOnce(healthWithoutCheckpoint);

    const store = useSystemStore();
    await store.loadHealth();

    expect(store.researchCheckpoint).toBe('NOT_RECORDED');
    expect(store.researchCheckpoint).not.toBe('f38dd00');
  });

  it('AC-A02: preserves arbitrary recorded checkpoint without overwriting or substituting', async () => {
    const customHealth = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      research_checkpoint: 'a1b2c3d',
      app_checkpoint: 'e5f6a7b',
      database: 'CONNECTED',
      frozen_demo_available: true,
    };

    vi.spyOn(api, 'get').mockResolvedValueOnce(customHealth);

    const store = useSystemStore();
    await store.loadHealth();

    expect(store.researchCheckpoint).toBe('a1b2c3d');
    expect(store.appCheckpoint).toBe('e5f6a7b');
  });

  // --- HOST LIVE OBSERVATION FRESHNESS & STABILITY REGRESSION TESTS ---

  it('FIX 1 & 2: successful health request has stable captured_at and repeated getter access does not change it', async () => {
    const mockHealth = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      research_checkpoint: 'f38dd00',
      app_checkpoint: '2ff3ad7',
      database: 'CONNECTED',
      frozen_demo_available: true,
    };

    vi.spyOn(api, 'get').mockResolvedValueOnce(mockHealth);

    const store = useSystemStore();
    await store.loadHealth();

    const env1 = store.normalizedHealth;
    const capturedAt1 = env1?.captured_at;
    expect(capturedAt1).toBeDefined();

    // Small delay to ensure that if getter were calling new Date(), the timestamp would change
    await new Promise((r) => setTimeout(r, 20));

    const env2 = store.normalizedHealth;
    const capturedAt2 = env2?.captured_at;

    // Must be strictly identical across repeated getter access
    expect(capturedAt2).toBe(capturedAt1);

    // Live host observations MUST have persisted_at = null
    expect(env1?.persisted_at).toBeNull();
    expect(env1?.metadata?.is_stale).toBe(false);
    expect(env1?.metadata?.freshness).toBe('FRESH_OBSERVATION');
  });

  it('FIX 2: failed refresh retains old timestamp and historical payload, visibly distinguishable from fresh observation', async () => {
    const initialHealth = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      research_checkpoint: 'f38dd00',
      app_checkpoint: '2ff3ad7',
      database: 'CONNECTED',
      frozen_demo_available: true,
    };

    // First request succeeds
    vi.spyOn(api, 'get').mockResolvedValueOnce(initialHealth);
    const store = useSystemStore();
    await store.loadHealth();

    const originalCapturedAt = store.healthCapturedAt;
    expect(store.connectivity).toBe('CONNECTED');
    expect(store.isHealthStale).toBe(false);

    // Second request (refresh) fails
    vi.spyOn(api, 'get').mockRejectedValueOnce(new Error('502 Bad Gateway: Host process restarting'));
    await store.loadHealth();

    // 1. Historical payload is preserved for diagnosis
    expect(store.health).toEqual(initialHealth);

    // 2. Original observation timestamp is preserved (NOT overwritten with failure time)
    expect(store.healthCapturedAt).toBe(originalCapturedAt);

    // 3. Current connectivity is DISCONNECTED, explicitly distinguishing failure from fresh state
    expect(store.connectivity).toBe('DISCONNECTED');
    expect(store.healthError).toBe('502 Bad Gateway: Host process restarting');
    expect(store.isHealthStale).toBe(true);

    // 4. Normalized envelope reflects retained stale status
    const envStale = store.normalizedHealth;
    expect(envStale).not.toBeNull();
    expect(envStale?.captured_at).toBe(originalCapturedAt);
    expect(envStale?.persisted_at).toBeNull();
    expect(envStale?.metadata?.is_stale).toBe(true);
    expect(envStale?.metadata?.freshness).toBe('STALE_RETAINED');
    expect(envStale?.metadata?.refresh_error).toBe('502 Bad Gateway: Host process restarting');
    expect(envStale?.metadata?.connectivity).toBe('DISCONNECTED');
  });

  it('FIX 3: capabilities observation uses its own independent timestamp and failure handling', async () => {
    const mockHealth = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      database: 'CONNECTED',
      research_checkpoint: 'f38dd00',
      app_checkpoint: '2ff3ad7',
      frozen_demo_available: true,
    };

    const mockCaps = {
      frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo cases' },
      live_generation: { status: 'AVAILABLE', description: 'Live generation' },
      replay: { status: 'AVAILABLE', description: 'Replay' },
      controlled_evaluation: { status: 'AVAILABLE', description: 'Evaluation' },
      components: { llm_drafting: 'AVAILABLE', webhooks: 'DISABLED' },
    };

    vi.spyOn(api, 'get')
      .mockResolvedValueOnce(mockHealth)
      .mockResolvedValueOnce(mockCaps);

    const store = useSystemStore();
    await store.loadHealth();
    await new Promise((r) => setTimeout(r, 20));
    await store.loadCapabilities();

    // Capabilities and Health have independent timestamps
    expect(store.healthCapturedAt).not.toBeNull();
    expect(store.capabilitiesCapturedAt).not.toBeNull();
    expect(store.capabilitiesCapturedAt).not.toBe(store.healthCapturedAt);

    const capsEnv = store.normalizedCapabilities;
    expect(capsEnv?.captured_at).toBe(store.capabilitiesCapturedAt);
    expect(capsEnv?.persisted_at).toBeNull();
    expect(capsEnv?.metadata?.is_stale).toBe(false);
  });

  it('FIX 3: health and capabilities refresh failures remain completely independent', async () => {
    const mockHealth = {
      status: 'HEALTHY',
      application: 'Grounded CTI Detection Engineering Demonstrator',
      api_version: 'v1',
      database: 'CONNECTED',
      research_checkpoint: 'f38dd00',
      app_checkpoint: '2ff3ad7',
      frozen_demo_available: true,
    };

    const mockCaps = {
      frozen_demo: { status: 'AVAILABLE', description: 'Frozen demo cases' },
      live_generation: { status: 'AVAILABLE', description: 'Live generation' },
      replay: { status: 'AVAILABLE', description: 'Replay' },
      controlled_evaluation: { status: 'AVAILABLE', description: 'Evaluation' },
      components: { llm_drafting: 'AVAILABLE', webhooks: 'DISABLED' },
    };

    // Initial load succeeds for both
    vi.spyOn(api, 'get')
      .mockResolvedValueOnce(mockHealth)
      .mockResolvedValueOnce(mockCaps);

    const store = useSystemStore();
    await store.refreshSystem();

    expect(store.healthError).toBeNull();
    expect(store.capabilitiesError).toBeNull();

    // Refresh: health fails, capabilities succeeds
    vi.spyOn(api, 'get')
      .mockRejectedValueOnce(new Error('503 Service Unavailable'))
      .mockResolvedValueOnce(mockCaps);

    await store.refreshSystem();

    // Health has error, capabilities remains healthy and error-free
    expect(store.healthError).toBe('503 Service Unavailable');
    expect(store.isHealthStale).toBe(true);
    expect(store.capabilitiesError).toBeNull();
    expect(store.isCapabilitiesStale).toBe(false);

    expect(store.normalizedHealth?.metadata?.is_stale).toBe(true);
    expect(store.normalizedCapabilities?.metadata?.is_stale).toBe(false);
  });
});
