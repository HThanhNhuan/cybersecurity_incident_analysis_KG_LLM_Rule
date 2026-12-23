/**
 * System Domain API Service.
 * Operations:
 * - GET /api/v1/health
 * - GET /api/v1/capabilities
 */

import { api } from '@/api/client';
import type { CapabilitiesResponse, HealthResponse } from '@/types/system';

export const systemService = {
  /** Verify system health, database reachability, and research checkpoints. */
  async getHealth(): Promise<HealthResponse> {
    return api.get<HealthResponse>('/health');
  },

  /** Inspect runtime component capabilities and adapter statuses. */
  async getCapabilities(): Promise<CapabilitiesResponse> {
    return api.get<CapabilitiesResponse>('/capabilities');
  },
};

