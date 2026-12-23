/**
 * Rule Evaluation Domain API Service.
 * Operations:
 * - POST /api/v1/rules/{rule_id}/evaluation-runs
 * - GET /api/v1/rules/{rule_id}/evaluation-runs
 * - GET /api/v1/evaluation-runs/{evaluation_run_id}
 */

import { api, LONG_RUNNING_TIMEOUT_MS } from '@/api/client';
import type {
  ApprovedDatasetSummary,
  EvaluationCreateRequest,
  EvaluationEventDetailResponse,
  EvaluationRunResponse,
} from '@/types/evaluation';

export const evaluationService = {
  /** Execute scientific benchmark evaluation for a Sigma rule against ground truth. */
  async create(
    ruleId: string,
    request?: EvaluationCreateRequest
  ): Promise<EvaluationRunResponse> {
    return api.post<EvaluationRunResponse>(
      `/rules/${encodeURIComponent(ruleId)}/evaluation-runs`,
      request,
      { timeoutMs: LONG_RUNNING_TIMEOUT_MS }
    );
  },

  /** List historical benchmark evaluation runs for a specific rule. */
  async listForRule(ruleId: string): Promise<EvaluationRunResponse[]> {
    return api.get<EvaluationRunResponse[]>(
      `/rules/${encodeURIComponent(ruleId)}/evaluation-runs`
    );
  },

  /** Retrieve full metrics, confusion matrix, and evidence card for a single evaluation. */
  async get(evaluationRunId: string): Promise<EvaluationRunResponse> {
    return api.get<EvaluationRunResponse>(
      `/evaluation-runs/${encodeURIComponent(evaluationRunId)}`
    );
  },

  /** List approved application evaluation datasets (read-only). */
  async listDatasets(): Promise<ApprovedDatasetSummary[]> {
    return api.get<ApprovedDatasetSummary[]>('/evaluation-datasets');
  },

  /** Read-only projection of telemetry fields and ground-truth rationale for one evaluated event. */
  async getEventDetail(evaluationRunId: string, eventId: string): Promise<EvaluationEventDetailResponse> {
    return api.get<EvaluationEventDetailResponse>(
      `/evaluation-runs/${encodeURIComponent(evaluationRunId)}/events/${encodeURIComponent(eventId)}`
    );
  },
};

