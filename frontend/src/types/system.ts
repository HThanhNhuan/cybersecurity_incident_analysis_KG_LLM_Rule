/**
 * System domain API types.
 * Modeled after backend/api/schemas/system.py.
 */

export type CapabilityStatus =
  | 'AVAILABLE'
  | 'AVAILABLE_CONTROLLED'
  | 'CONTROLLED_ONLY'
  | 'LIMITED'
  | 'NOT_CONFIGURED'
  | 'DISABLED';

export type ComponentKey =
  | 'retrieval'
  | 'knowledge_graph'
  | 'grounding_adapter'
  | 'llm_drafting'
  | 'webhooks';

export interface HealthResponse {
  status: string;
  application: string;
  api_version: string;
  research_checkpoint: string;
  app_checkpoint: string;
  database: string;
  frozen_demo_available: boolean;
}

export interface CapabilityDetail {
  status: CapabilityStatus | string;
  description: string;
  scope?: string;
  readiness_state?: string | null;
  execution_policy?: string | null;
  configured_provider?: string | null;
  configured_model?: string | null;
  external_execution_verified?: boolean | null;
  verification_note?: string;
  [key: string]: unknown;
}

export interface CapabilitiesResponse {
  frozen_demo: CapabilityDetail;
  live_generation: CapabilityDetail;
  replay: CapabilityDetail;
  controlled_evaluation: CapabilityDetail;
  components: Record<string, CapabilityStatus | string>;
}
