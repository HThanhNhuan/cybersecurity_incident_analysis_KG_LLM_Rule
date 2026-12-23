/**
 * Telemetry Replay Domain API Service.
 * Operations:
 * - POST /api/v1/rules/{rule_id}/replay-runs
 * - GET /api/v1/rules/{rule_id}/replay-runs
 * - GET /api/v1/replay-runs/{replay_run_id}
 */

import { api, LONG_RUNNING_TIMEOUT_MS } from '@/api/client';
import type { ReplayRunResponse } from '@/types/replay';

export const replayService = {
  /** Execute an empirical telemetry replay run for a compiled Sigma rule. */
  async create(ruleId: string): Promise<ReplayRunResponse> {
    return api.post<ReplayRunResponse>(
      `/rules/${encodeURIComponent(ruleId)}/replay-runs`,
      undefined,
      { timeoutMs: LONG_RUNNING_TIMEOUT_MS }
    );
  },

  /** List historical telemetry replay runs for a specific rule. */
  async listForRule(ruleId: string): Promise<ReplayRunResponse[]> {
    return api.get<ReplayRunResponse[]>(
      `/rules/${encodeURIComponent(ruleId)}/replay-runs`
    );
  },

  /** Retrieve full details and raw alert matches for a single replay execution. */
  async get(replayRunId: string): Promise<ReplayRunResponse> {
    return api.get<ReplayRunResponse>(
      `/replay-runs/${encodeURIComponent(replayRunId)}`
    );
  },
};

