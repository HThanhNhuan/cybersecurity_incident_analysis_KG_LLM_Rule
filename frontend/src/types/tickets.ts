/**
 * Security Ticket domain API types.
 * Modeled after backend/api/schemas/tickets.py and backend/api/routes/tickets.py.
 */

export type TicketSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type TicketStatus = 'INGESTED' | 'ENRICHED' | 'QUEUED' | 'GENERATING' | 'COMPLETED' | string;

export interface TicketCreateRequest {
  ticket_id: string;
  title: string;
  severity: TicketSeverity;
  raw_content: string;
}

export interface TicketQualityGateResult {
  gate_name?: string;
  passed?: boolean;
  status?: string;
  quality_score?: number;
  score?: number;
  completeness_score?: number;
  observable_validity_score?: number;
  content_signal_score?: number;
  provenance_completeness?: number;
  valid_observable_count?: number;
  invalid_observable_count?: number;
  duplicate_observable_count?: number;
  observable_candidates_truncated?: number;
  pre_extraction_truncation_count?: number;
  warnings?: string[];
  errors?: string[];
  rejected_observables?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface TicketResponse {
  id: string;
  ticket_id: string;
  title: string;
  severity: TicketSeverity;
  status: TicketStatus;
  raw_content: string;
  raw_hash: string;
  observables: Record<string, unknown>[];
  quality_gate_result: TicketQualityGateResult | Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface TicketListQueryParams {
  severity?: TicketSeverity;
  status?: TicketStatus;
  limit?: number;
  offset?: number;
}

export interface TicketListResponse {
  items: TicketResponse[];
  total: number;
  limit: number;
  offset: number;
}

