/**
 * Telemetry Replay domain API types.
 * Modeled after backend/api/schemas/replay.py.
 */

export interface ReplayRunResponse {
  id: string;
  rule_id: string;
  replay_status: string;
  telemetry_source: string;
  events_evaluated: number;
  match_count: number;
  execution_error_count: number;
  raw_matches: Record<string, unknown>[];
  executed_at: string;
}

