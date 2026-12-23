/**
 * Authoritative Case domain API types.
 * Modeled after backend/api/schemas/cases.py.
 */

import type { GenerationRunResponse } from './generation';
import type { RuleSummaryResponse } from './rules';

export interface AuthoritativeCaseSummary {
  case_id: string;
  ticket_id: string;
  title: string;
  severity: string;
  logical_rule_id: string;
  research_checkpoint: string;
  generation_run_id: string | null;
  rule_id: string | null;
  generation_architecture: string | null;
  replay_status: string | null;
  evaluation_status: string | null;
  cti_sources: string[] | null;
}

export interface AuthoritativeCaseDetail {
  case_id: string;
  ticket_id: string;
  logical_rule_id: string;
  title: string;
  severity: string;
  threat_behavior: string;
  cti_sources: string[];
  research_checkpoint: string;
  generation_architecture: string;
  generation_run_id: string | null;
  rule_id: string | null;
  replay_status: string | null;
  evaluation_status: string | null;
  known_scientific_limitations: string[];
}

export interface OpenFrozenCaseResponse {
  case_id: string;
  generation_run: GenerationRunResponse;
  rule: RuleSummaryResponse | null;
}

export interface FrozenE2CaseSummary {
  case_id: string;
  case_role: string;
  title: string;
  logsource_category: string;
  platform?: string | null;
  description?: string | null;
  incident_logsource?: string | null;
  required_logsource?: string | null;
  compiled_logsource?: string | null;
  overall_status: string;
  compiled: boolean;
  provisional_alignment: string;
  provisional_scope: string;
  sied_tp_fp_tn_fn: string;
  manifest_sha256: string;
  methodology_version: string;
  execution_mode: string;
  projected_run_id: string | null;
  projected_rule_id: string | null;
  limitations: string[];
}

export interface FrozenE2CaseDetail extends FrozenE2CaseSummary {
  abstained: boolean;
  abstention_reason?: string | null;
  manifest_verified: boolean;
  sied_events: Record<string, any>[];
  observed_facts: any[];
  reference_guidance: any[];
  graph_evidence: any[];
  llm_cited_graph_evidence_ids: string[];
  requirements: any[];
  canonical_candidates: any[];
  selected_candidate_ids?: string[];
  candidate_alias_to_id?: Record<string, string>;
  candidate_id_to_alias?: Record<string, string>;
  model_selected_aliases?: string[];
  model_selected_original_ids?: string[];
  model_selected_canonical_ids?: string[];
  compiled_canonical_ids?: string[];
  requirement_to_candidate_support: any;
  extraction_completeness_status?: string | null;
  provider_model?: string | null;
  dispatch_action?: string | null;
  response_recorded: boolean;
  inference_latency_seconds?: number | null;
  c0_accepted?: boolean | null;
  behavioral_verification?: any;
  final_spec_dict?: Record<string, any> | null;
  sigma_yaml?: string | null;
  errors: any[];
  artifacts?: Record<string, any>[];
  artifact_hashes: Record<string, any>;
}

export interface E2ConfigComparativeRow {
  config: string;
  total_events: number;
  determinate_events: number;
  compiled_positive: number;
  total_positive: number;
  structural_coverage_count: number;
  compilation_rate_pct: number | null;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  conditional_precision_pct: number | null;
  conditional_recall_pct: number | null;
  conditional_f1_pct: number | null;
  conditional_fpr_pct: number | null;
  e2e_attack_recall_pct: number | null;
  e2e_attack_recall_fraction: string | null;
  positive_attack_events_total: number;
  compiled_rules: number;
  abstained_cells: number;
  provisional_full: number;
  provisional_core_aligned_csv: number | null;
}

export interface E2ResearchIdentity {
  methodology_version: string;
  research_decision: string;
  manifest_sha256: string;
  manifest_verified: boolean;
  manuscript_reconciliation_status: string;
  historical_manuscript_scope: string;
  task05c_status: string;
}

export interface E2CaseConfigCell {
  case_id: string;
  ticket_title: string;
  logsource_category: string;
  case_role: string;
  config: string;
  batch_id: string;
  overall_status: string;
  terminal_outcome: string;
  compiled_sigma: boolean;
  structural_coverage: boolean;
  behavioral_alignment_provisional: string | null;
  detection_scope_provisional: string | null;
  sied_total_events: number;
  sied_determinate_events: number;
  sied_tp: number;
  sied_fp: number;
  sied_tn: number;
  sied_fn: number;
}

export interface E2SemanticConfigSummary {
  config: string;
  compiled_rules: number;
  positive_denominator: number;
  provisional_full: number;
  provisional_partial: number;
  scope_appropriate: number;
  scope_overly_broad: number;
  scope_overly_narrow: number;
  researcher_acceptance: string;
}

export interface E2ProvenanceConfigSummary {
  config: string;
  retrieved_graph_refs_total: number;
  cand_flat_only: number;
  cand_both: number;
  cand_graph_only: number;
  compiled_total: number;
  comp_flat_only: number;
  comp_both: number;
  comp_graph_only: number;
}

export interface E2PairedComparisonSummary {
  pair: string;
  cases_compared: number;
  both_succeeded: number;
  identical_normalized_dnf: number;
  tp_diff_sum?: number;
  fp_diff_sum?: number;
  tp_diff_llm_minus_det?: number;
  fp_diff_llm_minus_det?: number;
}

export interface E2BenignRobustnessConfigRow {
  config: string;
  population: string;
  evaluated_events: number;
  fp: number;
  tn: number;
  fpr_pct: number | null;
}

export interface E2ArtifactRegistryEntry {
  artifact_id: string;
  path: string;
  role: string;
  integrity_status: 'VERIFIED_SHA256' | 'DIGEST_COMPUTED_ONLY' | 'NOT_RECORDED' | 'MISSING' | 'MISMATCH';
  actual_sha256: string | null;
  expected_sha256: string | null;
}

export interface E2MetricProvenanceItem {
  metric_id: string;
  label: string;
  value: number | null;
  numerator: number | null;
  denominator: number | null;
  counting_unit: string;
  population: string;
  configuration: string;
  eligibility: string;
  source_artifact: string;
  derivation_method: string;
  integrity_status: string;
}

export interface E2ResearchSummaryResponse {
  research_decision: string;
  methodology_version: string;
  manifest_sha256: string;
  research_identity?: E2ResearchIdentity;
  cohort_summary: {
    total_cases: number;
    positive_cases: number;
    control_cases: number;
    configs_count: number;
    total_cells: number;
    deterministic_cells?: number;
    llm_cells?: number;
    compiled_rule_instances_total: number;
    total_evaluation_ledger_rows: number;
  };
  m3_highlights: {
    compiled_positive: number;
    total_positive: number;
    abstained_total: number;
    structural_coverage?: string;
    provisional_core_alignment: string;
    provisional_full_completeness: string;
    provisional_partial_completeness?: string;
    provisional_scope_breakdown?: {
      appropriate: number;
      overly_broad: number;
      overly_narrow: number;
    };
    provisional_status: string;
    cohort_e2e_attack_recall: string;
    kg_compiled_provenance: {
      flat_only: number;
      both: number;
      graph_only: number;
    };
  };
  llm_closure_accounting: {
    total_llm_cells: number;
    response_backed_cells: number;
    new_live_requests?: number;
    reused_identical_batch_responses?: number;
    deterministic_abstention_cells: number;
    unique_persisted_responses: number;
    migrated_e1_responses?: number;
    newly_executed_e2_responses?: number;
    total_inference_latency_seconds?: number;
    mean_latency_seconds?: number;
    median_latency_seconds?: number;
    total_prompt_tokens?: number;
    total_output_tokens?: number;
    total_tokens?: number;
    cost_source: string;
  };
  comparative_configs: E2ConfigComparativeRow[];
  case_config_matrix?: E2CaseConfigCell[];
  semantic_assessment?: {
    assessment_mode: string;
    researcher_acceptance: string;
    compiled_instances_total: number;
    by_config: E2SemanticConfigSummary[];
  };
  kg_contribution?: {
    provenance_by_config: E2ProvenanceConfigSummary[];
    paired_kg_comparisons: E2PairedComparisonSummary[];
    paired_llm_comparisons: E2PairedComparisonSummary[];
    paired_logic_reconciliation_notes: Array<Record<string, string>>;
  };
  benign_robustness?: {
    population_scope: string;
    note: string;
    by_config: E2BenignRobustnessConfigRow[];
  };
  supplementary_bp_egdg: {
    experiment: string;
    experiment_scope?: string;
    decision: string;
    compiled_positive: string;
    c0_v41_rejected_count?: number;
    behavioral_verification_rejected_count?: number;
    rejected: string;
    rejection_root_causes_count?: number;
    tp?: number;
    fp?: number;
    tn?: number;
    fn?: number;
    determinate_evaluated?: number;
    conditional_precision_pct?: number | null;
    conditional_recall_pct?: number | null;
    conditional_f1_pct: number | null;
    conditional_fpr_pct?: number | null;
    e2e_attack_recall_pct?: number | null;
    e2e_attack_recall_fraction?: string;
    cohort_e2e_attack_recall: string;
    benign_robustness?: {
      fp: number;
      tn: number;
      evaluated: number;
      fpr_pct: number | null;
    };
    da_bp_identical_to_dg_bp?: boolean;
  };
  metric_provenance?: E2MetricProvenanceItem[];
  artifact_integrity?: {
    manifest_path: string;
    manifest_sha256: string;
    expected_manifest_sha256: string;
    manifest_verified: boolean;
    artifact_registry?: E2ArtifactRegistryEntry[];
  };
  limitations: string[];
}

