/**
 * Rule Evaluation domain API types.
 * Modeled after backend/api/schemas/evaluation.py.
 */

export interface EvaluationCreateRequest {
  case_id?: string | null;
  dataset_id?: string | null;
  dataset_version?: string | null;
}

export interface EvaluationRunResponse {
  id: string;
  rule_id: string;
  evaluation_status: string;
  ground_truth_status: string;
  benchmark_type: string;
  leakage_status: string;
  tp: number | null;
  fp: number | null;
  tn: number | null;
  fn: number | null;
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  false_positive_rate: number | null;
  evidence_card_json: Record<string, unknown> | null;
  dataset_id?: string | null;
  dataset_version?: string | null;
  dataset_name?: string | null;
  evaluated_at: string;
}

export interface ApprovedDatasetSummary {
  dataset_id: string;
  version: string;
  status: string;
  benchmark_type: string;
  evaluation_objective: string;
  logsource: Record<string, unknown>;
  required_fields: string[];
  event_counts: Record<string, number>;
}

export interface EvaluationEventDetailResponse {
  evaluation_id: string;
  event_id: string;
  dataset_id: string;
  dataset_version: string;
  evaluation_unit: string | null;
  timestamp: string | null;
  logsource: Record<string, unknown>;
  telemetry_fields: Record<string, unknown>;
  ground_truth_label: string;
  ground_truth_rationale: string | null;
  category: string | null;
  predicted_positive: boolean | null;
  matched_predicates: string[];
  missing_fields: string[];
  classification: string | null;
  determinate_eligible: boolean;
  engine_status: string | null;
  engine_reason: string | null;
  execution_error: string | null;
}

