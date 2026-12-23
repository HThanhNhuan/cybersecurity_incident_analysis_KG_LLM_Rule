/**
 * Dashboard domain API types.
 * Modeled after backend/api/schemas/dashboard.py.
 */

export interface DashboardApplicationCounts {
  ticket_count: number;
  generation_run_count: number;
  completed_generation_count: number;
  failed_generation_count: number;
  rule_count: number;
  active_rule_count: number;
  frozen_case_count: number;
}

export interface DashboardControlledBenchmark {
  scope: string;
  research_checkpoint: string;
  macro_precision: number | null;
  macro_recall: number | null;
  macro_f1: number | null;
  macro_fpr: number | null;
  leakage_status: string;
  verdict: string;
  note: string;
}

export interface DashboardSigmaConformance {
  scope: string;
  pysigma_parse_rate: number;
  json_schema_valid_rate: number;
  overall_status: string;
}

export interface DashboardSummaryResponse {
  application: DashboardApplicationCounts & {
    succeeded_generation_count?: number;
    successful_generation_count?: number;
    abstained_generation_count?: number;
    running_generation_count?: number;
    e2_research_case_count?: number;
  };
  controlled_benchmark: DashboardControlledBenchmark;
  sigma_conformance: DashboardSigmaConformance;
  ticket_severity_counts?: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  } | null;
  rule_status_counts?: {
    active: number;
    draft: number;
    invalid: number;
    validated: number;
  } | null;
  operational_conformance?: {
    numerator: number;
    denominator: number;
    rate: number | null;
  } | null;
  run_status_breakdown?: Record<string, number> | null;
  run_origin_breakdown?: Record<string, number> | null;
}

