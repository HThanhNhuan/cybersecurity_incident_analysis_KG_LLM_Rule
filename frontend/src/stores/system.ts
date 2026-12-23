import { defineStore } from 'pinia';
import { ApiError, getApiBaseUrl } from '@/api/client';
import { systemService } from '@/services/systemService';
import {
  CapabilitiesResponse,
  CapabilityDetail,
  HealthResponse,
} from '@/types/system';
import {
  createNormalizedEnvelope,
  type NormalizedRecordEnvelope,
} from '@/types/evidence';

export type ConnectivityStatus = 'CONNECTED' | 'DEGRADED' | 'DISCONNECTED';

export type { CapabilitiesResponse, CapabilityDetail, HealthResponse };

export const useSystemStore = defineStore('system', {
  state: () => ({
    health: null as HealthResponse | null,
    capabilities: null as CapabilitiesResponse | null,
    healthLoading: false,
    capabilitiesLoading: false,
    healthError: null as string | null,
    capabilitiesError: null as string | null,
    healthStatusCode: null as number | null,
    capabilitiesStatusCode: null as number | null,
    lastChecked: null as Date | null,
    healthCapturedAt: null as string | null,
    capabilitiesCapturedAt: null as string | null,
  }),

  getters: {
    connectivity(state): ConnectivityStatus {
      if (state.healthLoading && !state.health) {
        return 'DISCONNECTED';
      }
      if (state.healthError || !state.health) {
        return 'DISCONNECTED';
      }
      if (state.health.status === 'HEALTHY' && state.health.database === 'CONNECTED') {
        return 'CONNECTED';
      }
      return 'DEGRADED';
    },

    isHealthStale(state): boolean {
      return Boolean(state.healthError && state.health);
    },

    isCapabilitiesStale(state): boolean {
      return Boolean(state.capabilitiesError && state.capabilities);
    },

    researchCheckpoint(state): string {
      return state.health?.research_checkpoint ?? 'NOT_RECORDED';
    },

    appCheckpoint(state): string {
      return state.health?.app_checkpoint ?? '—';
    },

    isLlmConfigured(state): boolean {
      const status = state.capabilities?.components?.llm_drafting;
      return status === 'AVAILABLE' || status === 'AVAILABLE_CONTROLLED';
    },

    isWebhooksConfigured(state): boolean {
      return state.capabilities?.components?.webhooks === 'AVAILABLE';
    },

    gatewayOrigin(): string {
      try {
        const raw = getApiBaseUrl();
        if (!raw || typeof raw !== 'string') return 'UNKNOWN';
        const url = new URL(raw);
        return url.host || 'UNKNOWN';
      } catch {
        return 'UNKNOWN';
      }
    },

    isDatabaseError(state): boolean {
      if (state.healthStatusCode === 503) return true;
      if (state.health && state.health.database !== 'CONNECTED') return true;
      if (state.healthError && /database|sqlite/i.test(state.healthError)) return true;
      return false;
    },

    isTimeoutError(state): boolean {
      if (!state.healthError) return false;
      return /timeout|timed out|aborted/i.test(state.healthError);
    },

    normalizedHealth(state): NormalizedRecordEnvelope<HealthResponse> | null {
      if (!state.health) return null;
      const isStale = Boolean(state.healthError);
      return createNormalizedEnvelope(
        state.health,
        'HOST_LIVE_OBSERVATION',
        '/api/v1/health',
        null,
        'RUNTIME_VERIFIED',
        null, // Live host observations have persisted_at = null
        state.health.status,
        [],
        {
          is_stale: isStale,
          freshness: isStale ? 'STALE_RETAINED' : 'FRESH_OBSERVATION',
          refresh_error: state.healthError,
          connectivity: this.connectivity,
        },
        state.healthCapturedAt
      );
    },

    normalizedCapabilities(state): NormalizedRecordEnvelope<CapabilitiesResponse> | null {
      if (!state.capabilities) return null;
      const isStale = Boolean(state.capabilitiesError);
      return createNormalizedEnvelope(
        state.capabilities,
        'HOST_LIVE_OBSERVATION',
        '/api/v1/capabilities',
        null,
        'RUNTIME_VERIFIED',
        null, // Live host observations have persisted_at = null
        null,
        [],
        {
          is_stale: isStale,
          freshness: isStale ? 'STALE_RETAINED' : 'FRESH_OBSERVATION',
          refresh_error: state.capabilitiesError,
        },
        state.capabilitiesCapturedAt
      );
    },
  },

  actions: {
    async loadHealth(): Promise<void> {
      this.healthLoading = true;
      this.healthError = null;
      this.healthStatusCode = null;
      try {
        const data = await systemService.getHealth();
        this.health = data;
        this.healthCapturedAt = new Date().toISOString();
        this.lastChecked = new Date();
        this.healthStatusCode = 200;
      } catch (err) {
        if (err instanceof ApiError) {
          this.healthError = err.message;
          this.healthStatusCode = err.status || null;
        } else {
          this.healthError = err instanceof Error ? err.message : 'Failed to reach health endpoint';
          this.healthStatusCode = null;
        }
        // Preserve previous health and healthCapturedAt if transient error, do not overwrite timestamp
      } finally {
        this.healthLoading = false;
      }
    },

    async loadCapabilities(): Promise<void> {
      this.capabilitiesLoading = true;
      this.capabilitiesError = null;
      this.capabilitiesStatusCode = null;
      try {
        const data = await systemService.getCapabilities();
        this.capabilities = data;
        this.capabilitiesCapturedAt = new Date().toISOString();
        this.capabilitiesStatusCode = 200;
      } catch (err) {
        if (err instanceof ApiError) {
          this.capabilitiesError = err.message;
          this.capabilitiesStatusCode = err.status || null;
        } else {
          this.capabilitiesError =
            err instanceof Error ? err.message : 'Failed to reach capabilities endpoint';
          this.capabilitiesStatusCode = null;
        }
        // Preserve previous capabilities and capabilitiesCapturedAt if transient error
      } finally {
        this.capabilitiesLoading = false;
      }
    },

    async refreshSystem(): Promise<void> {
      await Promise.allSettled([this.loadHealth(), this.loadCapabilities()]);
    },
  },
});
