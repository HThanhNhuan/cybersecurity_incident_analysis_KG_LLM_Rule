/**
 * Security Ticket Domain API Service.
 * Operations:
 * - POST /api/v1/tickets
 * - GET /api/v1/tickets
 * - GET /api/v1/tickets/{ticket_id}
 * - POST /api/v1/tickets/{ticket_id}/generation-runs
 * - POST /api/v1/tickets/{ticket_id}/research-ablation
 */

import { api, LONG_RUNNING_TIMEOUT_MS } from '@/api/client';
import type {
  TicketCreateRequest,
  TicketListQueryParams,
  TicketListResponse,
  TicketResponse,
} from '@/types/tickets';
import type {
  GenerationCreateRequest,
  GenerationRunResponse,
} from '@/types/generation';
import type {
  AblationComparison,
  AblationQueryParams,
  AblationSuiteResults,
} from '@/types/research';

export const ticketService = {
  /** Ingest a new unstructured threat report or security ticket. */
  async create(request: TicketCreateRequest): Promise<TicketResponse> {
    return api.post<TicketResponse>('/tickets', request);
  },

  /** List ingested security tickets with optional filtering and pagination. */
  async list(params?: TicketListQueryParams): Promise<TicketListResponse> {
    return api.get<TicketListResponse>('/tickets', { params });
  },

  /** Retrieve ticket details by internal UUID or business ticket ID. */
  async get(ticketId: string): Promise<TicketResponse> {
    return api.get<TicketResponse>(`/tickets/${encodeURIComponent(ticketId)}`);
  },

  /**
   * Execute live rule generation starting from an ingested security ticket.
   * Path: POST /api/v1/tickets/{ticket_id}/generation-runs
   */
  async generate(
    ticketId: string,
    request: GenerationCreateRequest = {}
  ): Promise<GenerationRunResponse> {
    return api.post<GenerationRunResponse>(
      `/tickets/${encodeURIComponent(ticketId)}/generation-runs`,
      request,
      { timeoutMs: LONG_RUNNING_TIMEOUT_MS }
    );
  },

  /**
   * Execute a controlled ablation run on a ticket comparing Flat Retrieval vs KG-Assisted.
   * Path: POST /api/v1/tickets/{ticket_id}/research-ablation
   */
  async runAblation(
    ticketId: string,
    params?: AblationQueryParams
  ): Promise<AblationComparison> {
    return api.post<AblationComparison>(
      `/tickets/${encodeURIComponent(ticketId)}/research-ablation`,
      undefined,
      { params, timeoutMs: LONG_RUNNING_TIMEOUT_MS }
    );
  },

  /**
   * Retrieve structured results of the pre-computed APP-4.4B paired ablation experiment suite.
   * Path: GET /api/v1/research/ablation-results
   */
  async getAblationResults(): Promise<AblationSuiteResults> {
    return api.get<AblationSuiteResults>('/research/ablation-results');
  },
};

