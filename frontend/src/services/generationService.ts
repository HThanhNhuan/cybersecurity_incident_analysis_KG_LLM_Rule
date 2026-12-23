/**
 * Rule Generation Domain API Service.
 * Operations:
 * - GET /api/v1/generation-runs/{generation_run_id}
 * - GET /api/v1/generation-runs/{generation_run_id}/research-trace
 *
 * NOTE:
 * - There is strictly NO global GET /api/v1/generation-runs collection endpoint.
 * - POST /tickets/{ticket_id}/generation-runs is canonically owned by ticketService.generate().
 */

import { api } from '@/api/client';
import type { GenerationRunResponse, GenerationRunListResponse } from '@/types/generation';
import type { ResearchIntegrationTrace } from '@/types/research';

export const generationService = {
  /** Retrieve full stage-by-stage audit details of a specific generation run. */
  async get(runId: string): Promise<GenerationRunResponse> {
    return api.get<GenerationRunResponse>(
      `/generation-runs/${encodeURIComponent(runId)}`
    );
  },

  /** List generation runs with optional status filtering and pagination. */
  async listRuns(params?: {
    status?: string;
    ticket_id?: string;
    limit?: number;
    offset?: number;
  }): Promise<GenerationRunListResponse> {
    return api.get<GenerationRunListResponse>(`/generation-runs`, { params });
  },

  /** Reconstruct complete scientific ResearchIntegrationTrace for a generation run. */
  async getResearchTrace(runId: string): Promise<ResearchIntegrationTrace> {
    return api.get<ResearchIntegrationTrace>(
      `/generation-runs/${encodeURIComponent(runId)}/research-trace`
    );
  },

  /** Retrieve SHA-256-verified E2 investigation bundle for a generation run. */
  async getE2Investigation(runId: string): Promise<Record<string, any>> {
    return api.get<Record<string, any>>(
      `/generation-runs/${encodeURIComponent(runId)}/e2-investigation`
    );
  },
};

