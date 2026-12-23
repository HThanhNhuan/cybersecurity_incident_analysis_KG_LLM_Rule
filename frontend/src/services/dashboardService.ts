/**
 * Dashboard Domain API Service.
 * Operations:
 * - GET /api/v1/dashboard/summary
 */

import { api } from '@/api/client';
import type { DashboardSummaryResponse } from '@/types/dashboard';

export const dashboardService = {
  /** Retrieve high-level demonstrator counts and frozen research benchmark summary. */
  async getSummary(): Promise<DashboardSummaryResponse> {
    return api.get<DashboardSummaryResponse>('/dashboard/summary');
  },
};

