/**
 * Sigma Rule domain API types.
 * Modeled after backend/api/schemas/rules.py and backend/api/routes/rules.py.
 */

export interface RuleSummaryResponse {
  id: string;
  logical_rule_id: string;
  version: number;
  title: string;
  level: string;
  status: string;
  artifact_sha256: string;
  authoritative_case_id: string | null;
  created_at: string;
  generation_run_id?: string | null;
  ticket_id?: string | null;
  ticket_business_id?: string | null;
  ticket_severity?: string | null;
  last_validation_score?: number | null;
  last_validation_status?: 'PASS' | 'FAIL' | 'WARNING' | 'NOT_EVALUATED' | 'UNKNOWN' | string | null;
  execution_origin?: 'LIVE_GENERATION' | 'FROZEN_DEMO' | 'FROZEN_E2_RESEARCH_REPLAY' | 'UNKNOWN' | string | null;
}

export interface RuleListQueryParams {
  status?: string;
  logical_rule_id?: string;
  authoritative_case_id?: string;
  limit?: number;
  offset?: number;
}

export interface RuleListResponse {
  items: RuleSummaryResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface ValidationRunResponse {
  id: string;
  rule_id: string;
  conformance_status: string;
  pysigma_valid: boolean;
  schema_valid: boolean;
  issues: Record<string, unknown>[];
  evaluated_at: string;
}

export interface TranslationRunResponse {
  id: string;
  rule_id: string;
  target_backend: string;
  pipeline: string | null;
  conversion_status: string;
  query_text: string | null;
  field_compatibility: Record<string, unknown> | null;
  pipeline_field_compatibility: Record<string, unknown> | null;
  error_message: string | null;
  translated_at: string;
}

export interface RuleDetailResponse extends RuleSummaryResponse {
  generation_run_id: string | null;
  detection_specification_id: string | null;
  sigma_yaml: string;
  manifest: Record<string, unknown>;
  artifact_path: string | null;
  validations: ValidationRunResponse[];
  translations: TranslationRunResponse[];
}

