import type { EvaluationData } from '@/utils/evaluationGate';

export type Aw08TabId = 'tab01' | 'tab02' | 'tab03' | 'tab04' | 'tab05' | 'tab06';

export interface Aw08TabDefinition {
  id: Aw08TabId;
  code: string;
  label: string;
  subtitle: string;
}

export interface NumericInspectionResult {
  ok: boolean;
  value: number | null;
  reason: string;
  display: string;
}

export interface SafeRatioResult {
  ok: boolean;
  value: number | null;
  reason: string;
  display: string;
}

export type PillVariant = 'ok' | 'info' | 'warn' | 'danger' | 'muted';

export interface Aw08DatabaseInvariant {
  path: string;
  expected_sha256: string;
  observed_sha256: string;
  observed_size_bytes: number;
  verification_status: string;
}

export interface Aw08GateParity {
  parity_status: string;
  fixtures_tested: number;
  fixtures_passed: number;
  checked_at: string;
}

export interface Aw08ExtractionSummary {
  total_experiments: number;
  total_observations: number;
  claim_verification_counts: Record<string, number>;
  claim_extraction_counts: Record<string, number>;
  unresolved_observation_ids: string[];
  computed_verification_counts: Record<string, number>;
}

export interface Aw08ArtifactManifestSummary {
  total_artifacts: number;
  status_counts: Record<string, number>;
  expected_manifest_path: string;
  observed_manifest_path: string;
  computed_status_counts: Record<string, number>;
}

export interface Aw08BundleMeta {
  system_name: string;
  thesis_title: string;
  milestone: string;
  generated_at: string;
  registry_generated_at: string;
  registry_sha256: string;
  observed_manifest_sha256: string;
  total_experiments: number;
  total_observations: number;
  database_invariant: Aw08DatabaseInvariant;
  ground_truth_gate_parity: Aw08GateParity;
  extraction_summary: Aw08ExtractionSummary;
  artifact_manifest_summary: Aw08ArtifactManifestSummary;
}

export interface Aw08OverviewReconciliation {
  total_registry_entries: number;
  historical_complete: number;
  partially_evaluated: number;
  incomplete_pilots: number;
  deferred_protocols: number;
  lifecycle_counts: Record<string, number>;
  experiment_type_counts: Record<string, number>;
}

export interface Aw08RqEvidenceRoles {
  primary_experiment_ids: string[];
  supporting_experiment_ids: string[];
  deferred_experiment_ids: string[];
}

export interface Aw08CentralResearchQuestion {
  crq_id: string;
  namespace: string;
  status: string;
  sections?: string;
  title: string;
  statement: string;
  source_doc: string;
}

export interface Aw08ResearchQuestion {
  rq_id: string;
  namespace: string;
  status: string;
  sections?: string;
  title: string;
  statement: string;
  source_doc: string;
  experiment_ids: string[];
  evidence_roles?: Aw08RqEvidenceRoles;
  home_tab: Aw08TabId;
  notes: string;
}

export interface Aw08ResearchQuestionNamespaces {
  thesis_manuscript_status: string;
  central_research_question?: Aw08CentralResearchQuestion;
  historical_rule5: Aw08ResearchQuestion[];
  historical_repo_rqs: Aw08ResearchQuestion[];
  thesis_candidate_rqs: Aw08ResearchQuestion[];
}

export interface Aw08ProviderAttribution {
  provider_metadata_status?: string;
  artifact_recorded_model_identifier?: string | null;
  requested_model?: string | null;
  independently_established_runtime_model?: string | null;
  controlled_provider_identity?: string | null;
  [key: string]: unknown;
}

export interface Aw08Experiment {
  qualified_id: string;
  historical_id: string;
  title: string;
  experiment_type: string;
  execution_lifecycle: string;
  ground_truth_availability: string;
  metric_eligibility: string;
  reproducibility_status: string;
  evidence_reconstruction_status: string | null;
  experimental_reproduction_status: string | null;
  artifact_integrity_status: string;
  provider_attribution: Aw08ProviderAttribution;
  dataset_scope: Record<string, unknown>;
  hypothesis_provenance: string;
  interpretation_boundaries: string[];
  artifact_paths: string[];
  claim_verification_summary: Record<string, unknown>;
  verification_counts: Record<string, number>;
  observation_count: number;
  observation_ids: string[];
  home_tab: Aw08TabId;
  group: string;
  thesis_rq_links?: string[];
  evidence_role?: string | null;
}

export interface Aw08Observation {
  observation_id: string;
  qualified_id: string;
  historical_id: string;
  home_tab: Aw08TabId;
  description: string;
  formatted_display: string;
  recorded_value: unknown;
  recalculated_value: unknown;
  recalculation: string | null;
  claim_verification_status: string;
  claim_extraction_status: string;
  metric_eligibility: string;
  ground_truth_availability: string;
  artifact_integrity_status: string;
  interpretation_boundary: string;
  validation_notes: string | string[];
  source_artifact_path: string;
  source_locator: string;
  source_artifact_sha256_observed: string | null;
  numerator: number | null;
  denominator: number | null;
}

export interface Aw08DetailRecord {
  detail_id: string;
  qualified_id: string;
  home_tab: Aw08TabId;
  title: string;
  value_display: string;
  source_artifact_path: string;
  source_locator: string;
  source_artifact_sha256_observed: string;
  raw_excerpt: string;
  scope_note: string;
}

export interface Aw08CtiFamilyMetrics {
  precision: number;
  recall: number;
  f1: number;
  tp?: number;
  fp?: number;
  fn?: number;
  included_types?: string[];
}

export interface Aw08CtiReportRow {
  report_id: string;
  title: string;
  stratum: string;
  extracted_count?: number;
  ground_truth_count?: number;
  tp: number;
  fp: number;
  fn: number;
  precision: number | string;
  recall: number | string;
  f1: number | string;
  tp_unique: number;
  fp_unique: number;
  fn_unique: number;
  precision_unique: number | string;
  recall_unique: number | string;
  f1_unique: number | string;
  fp_categories?: Record<string, number>;
  fn_categories?: Record<string, number>;
}

export interface Aw08CtiDetail {
  source_path: string;
  occurrence_micro: {
    total_extracted: number;
    total_ground_truth: number;
    tp: number;
    fp: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
  };
  unique_micro: {
    tp_unique: number;
    fp_unique: number;
    fn_unique: number;
    precision: number;
    recall: number;
    f1: number;
  };
  macro_occurrence: Record<string, number>;
  macro_unique: Record<string, number>;
  by_high_level_group_occurrence: {
    mitre_attack_types: Aw08CtiFamilyMetrics;
    threat_entity_types: Aw08CtiFamilyMetrics;
    ioc_types: Aw08CtiFamilyMetrics;
  };
  report_count: number;
  reports: Aw08CtiReportRow[];
  fp_category_totals: Record<string, number>;
  fn_category_totals: Record<string, number>;
}

export interface Aw08ErEntityTypeCount {
  entity_type: string;
  count: number;
}

export interface Aw08ErDetail {
  source_path: string;
  source_sha256_observed: string;
  manifest_status: string;
  total_evidence_records: number;
  total_evidence_entity_refs: number;
  total_canonical_entities: number;
  merge_operation_count: number;
  deterministic_merge_count: number;
  strong_merge_count: number;
  correlated_canonical_entity_count: number;
  unresolved_single_source_count: number;
  cross_source_overlap: {
    cti_realm_and_mitre_attack: number;
    cti_mitre_shared_techniques: number;
    cti_mitre_shared_threat_entities: number;
    cti_realm_and_digitalside: number;
    mitre_attack_and_digitalside: number;
    cti_realm_and_mitre_attack_and_digitalside: number;
  };
  breakdown_by_strength: Record<string, number>;
  breakdown_by_entity_type: Aw08ErEntityTypeCount[];
}

export interface Aw08KgSubgraphNode {
  node_id: string;
  type: string;
  label: string;
  canonical_entity_id: string;
  canonical_value: string | null;
  historical_alias: string | null;
  quality_flags: string[];
  stix_id: string | null;
  source: string;
  is_seed: boolean;
}

export interface Aw08KgSubgraphEdge {
  edge_id: string;
  source_id: string;
  target_id: string;
  relation_type: string;
  graph_scope: string;
  confidence: number | null;
}

export interface Aw08KgMechanismStep {
  step: string;
  summary: string;
}

export interface Aw08KgDetail {
  sources: string[];
  runtime_totals: {
    total_nodes: number;
    total_edges: number;
    operational_edges: number;
    reference_edges: number;
    evaluation_only_edges: number;
    deterministic_edges: number;
  };
  evaluation_store_totals: {
    scenario_nodes: number;
    evaluation_edges: number;
  };
  isolation_verification: {
    evaluation_only_edges_in_runtime_edges: number;
    evaluation_only_edges_in_runtime_incoming: number;
    evaluation_only_edges_in_runtime_outgoing: number;
    status: string;
  };
  degree_summary: {
    average_total_degree: number;
    average_in_degree: number;
    average_out_degree: number;
    max_in_degree: number;
    max_out_degree: number;
    max_total_degree?: number;
    isolated_nodes?: number;
    zero_in_degree_nodes?: number;
    zero_out_degree_nodes?: number;
  };
  connectivity_summary: {
    connected_components_count: number;
    isolated_components_count?: number;
    weakly_connected_components_count: number;
    largest_component_size: number;
  };
  node_type_distribution: Array<{ type: string; count: number }>;
  edge_relation_distribution: Array<{ relation: string; count: number }>;
  edge_scope_distribution: Record<string, number>;
  bounded_subgraph: {
    selection_policy: string;
    full_nodes: number;
    full_edges: number;
    subgraph_node_count: number;
    subgraph_edge_count: number;
    nodes: Aw08KgSubgraphNode[];
    edges: Aw08KgSubgraphEdge[];
  };
  kg_mechanism: {
    summary?: string;
    source_doc?: string;
    pipeline_stages: Array<{ stage: string; desc: string }>;
    exposure_distinction: Array<{ label: string; detail: string }>;
  };
  kg4b: {
    query_count: number;
    tier2_specific_summary: {
      harmful_displacements: number;
      isolated_evidence_connected: number;
      lost_target_hits: number;
      net_new_target_hits: number;
      net_target_gain: number;
      queries_using_strong_paths: number;
      query_verdicts_vs_method_d: {
        degraded: number;
        improved: number;
        unchanged: number;
      };
      strong_candidates_generated: number;
      strong_candidates_rejected: number;
      strong_candidates_selected: number;
      strong_edges_added: number;
      strong_entities_activated: number;
    };
    aggregate_metrics: Record<string, Record<string, number>>;
  };
}

export interface Aw08RetAblationRow {
  key: string;
  label: string;
  mode: string;
  total_queries: number;
  mean_p_at_5: number;
  mean_r_at_5: number;
  mean_r_at_10: number;
  mean_mrr: number;
  mean_ndcg_at_10: number;
  micro_hits_top_10: number;
  micro_ground_truth_total: number;
  micro_r_at_10: number | null;
  source_coverage_pct: Record<string, number>;
}

export interface Aw08Kg4aMethod {
  key: string;
  label: string;
  mean_precision_at_10: number;
  mean_recall_at_10: number;
  mrr: number;
  ndcg_at_10: number;
  complete_bundle_rate: number;
  budget_feasible_complete_rate: number;
  improved: number;
  unchanged: number;
  degraded: number;
}

export interface Aw08Kg4aQueryRow {
  query_id: string;
  ticket_id: string;
  query_type: string;
  target_count: number;
  budget_feasible: boolean;
  adaptive_triggered: boolean;
  trigger_reasons: string[];
  a_r10: number;
  b_r10: number;
  c_r10: number;
  d_r10: number;
  a_ndcg: number;
  b_ndcg: number;
  d_ndcg: number;
  delta_b_vs_a_r10: number;
  delta_d_vs_a_r10: number;
}

export interface Aw08ArchitectureEntry {
  arch_id: string;
  name: string;
  pipeline_flow: string;
  status: string;
  evidence_scope: string;
}

export interface Aw08App44bPairRecord {
  pair_id: string;
  ticket_id: string;
  cohort: string;
  pair_classification: string;
  flat_run_id: string;
  flat_status_in_snapshot: string;
  flat_ticket_matches: boolean;
  kg_run_id: string;
  kg_status_in_snapshot: string;
  kg_ticket_matches: boolean;
}

export interface Aw08RetDiscrepancyRow {
  metric: string;
  reviewed_value: number;
  repo_macro_value: number;
  repo_micro_value: number | null;
  status: string;
}

export interface Aw08RetAblationDetail {
  thesis_reconciliation_status: string;
  holdout_source_sha256: string;
  previously_reviewed_discrepancies: Aw08RetDiscrepancyRow[];
  ret_ablations: Aw08RetAblationRow[];
  kg4a_methods: Aw08Kg4aMethod[];
  kg4a_diagnostics: {
    total_queries: number;
    adaptive_trigger_count: number;
    adaptive_trigger_rate: number;
    total_graph_candidates_generated: number;
    method_d_promoted_graph_candidates: number;
    method_d_flat_items_displaced: number;
    method_d_harmful_displacements: number;
    method_d_beneficial_displacements: number;
    total_eval_only_edges_traversed: number;
  };
  kg4a_per_query: Aw08Kg4aQueryRow[];
  kg4b_aggregate: Record<string, Record<string, number>>;
  kg4b_tier2_summary: Aw08KgDetail['kg4b']['tier2_specific_summary'];
  architectures: Aw08ArchitectureEntry[];
  app44b_reconciliation: {
    paired_cases_reported: number;
    paired_runs_reported: number;
    matched_pair_run_ids_in_snapshot: number;
    completed_pair_runs_in_snapshot: number;
    failed_pair_runs_in_snapshot: number;
    preexisting_baseline_runs_in_snapshot: number;
    total_snapshot_runs: number;
    architecture_filtered_snapshot_runs: number;
    cohort_resolution_status: string;
    pair_records: Aw08App44bPairRecord[];
  };
  app44b_pair_metrics: {
    attempted_pairs: number;
    completed_pairs: number;
    identical_normalized_rules: number;
    divergent_normalized_rules: number;
    failed_pairs: number;
  };
  causal_exposure_chain: {
    traversed_edges_smoke_a0: number;
    prompt_triples_smoke_a0: number;
    prompt_triples_smoke_a1: number;
    level7_rule_influence_app44b: number;
    completed_identical_pairs: number;
  };
}

export interface Aw08LlmTrialRow {
  trial_id: string;
  ticket_id: string;
  repetition_index: number;
  model_identifier: string;
  provider_mode: string;
  provider_call_status: string;
  structured_output_status: string;
  validation_status: string;
  error_categories: string;
  latency_ms: number | null;
  total_tokens: number | null;
  generation_error: string;
  generation_error_class: string;
}

export interface Aw08App44cPolicyRow {
  policy: string;
  n: number;
  initial_verified: number;
  final_verified: number;
  initial_rejected: number;
  recovered: number;
  recovery_rate: number;
  mean_attempts: number;
}

export interface Aw08App44cSuite {
  version: string;
  run_dir: string;
  obs_id: string;
  policies: Aw08App44cPolicyRow[];
}

export interface Aw08LlmDetail {
  stability: {
    source_summary: string;
    source_trials: string;
    total_trials: number;
    total_attempted_calls: number;
    successful_provider_responses: number;
    schema_valid_model_responses: number;
    failed_api_calls: number;
    overall_status_distribution: Record<string, number>;
    validator_error_distribution: Record<string, number>;
    structural_metrics: {
      mean_field_jaccard: number | null;
      mean_attack_jaccard: number | null;
      mean_selection_fields_jaccard: number | null;
      mean_selection_values_jaccard: number | null;
      mean_log_source_agreement: number | null;
      mean_condition_agreement: number | null;
    };
    latency_summary: Record<string, { mean?: number | null; median?: number | null; min?: number | null; max?: number | null }>;
    token_summary: Record<string, unknown>;
    evaluable_tickets: string[];
    excluded_tickets: string[];
    trials: Aw08LlmTrialRow[];
  };
  controlled_grounding: {
    source_path: string;
    provider_mode: string;
    provider_model: string;
    eligible_for_live_llm_analysis: boolean;
    scientific_notice: string;
    total_runs_inspected: number;
    excluded_runs: number;
    evaluated_drafts: number;
    unique_tickets: number;
    verified_count: number;
    verified_rate: number;
    needs_revision_count: number;
    needs_revision_rate: number;
    error_counts: Record<string, number>;
  };
  app44c_revision: Aw08App44cSuite[];
}

export interface Aw08CanonicalCaseOwnership {
  authoritative_case_id: string;
  selection_policy: string;
  matching_version_rows_count: number;
  total_case_rule_rows_in_db: number;
  ticket_id: string;
  manifest_ticket_id: string;
  manifest_ticket_discrepancy_preserved: boolean;
  attack_technique_id: string;
  db_rule_id: string;
  logical_rule_id: string;
  rule_version: number;
  sigma_yaml_uuid: string;
  yaml_file_uuid: string;
  generation_run_id: string;
  detection_specification_id: string;
  artifact_path: string;
  artifact_sha256_db: string | null;
  artifact_sha256_observed: string | null;
  hash_verification_state: 'MATCH' | 'HASH_MISSING' | 'MISMATCH';
  evaluation_runs?: Array<Record<string, unknown>>;
  replay_runs?: Array<Record<string, unknown>>;
  benchmark_event_ids?: string[];
  replay_case02_event_ids_count?: number | null;
  evaluation_runs_count: number;
  replay_runs_count: number;
}

export interface Aw08RobustnessVariantRow {
  variant_id: string;
  base_case_id: string;
  variant_group: string;
  description: string;
  expected_label: string;
  predicted_match: boolean;
  correct: boolean;
  outcome_kind: string;
  failure_category: string;
  changed_dimension: string;
  validity_status: string;
}

export interface Aw08RuleEngineeringDetail {
  canonical_case_ownership: Aw08CanonicalCaseOwnership[];
  aw06_wp3_coverage: {
    positive_control_decision: string | null;
    negative_controls_count: number;
    negative_controls_blocked: number;
    compilation_repetitions: number | null;
    distinct_yaml_hashes: number | null;
    pysigma_ast_passed: number | null;
    pysigma_ast_attempted: number | null;
    pysigma_version: string | null;
  };
  rule5: {
    official_gate_eligible: boolean;
    official_gate_status: string;
    canonical_gate_input: EvaluationData;
    cases: Array<{
      case_id: string;
      label: string;
      tp: number;
      fp: number;
      tn: number;
      fn: number;
      events: number;
      precision: number;
      recall: number;
      fpr: number;
      evaluation_status: string;
      leakage_status: string;
      rule_id: string;
    }>;
    excluded_case: {
      case_id: string;
      reason: string;
    };
    micro: {
      events: number;
      attack_events: number;
      benign_events: number;
      tp: number;
      fp: number;
      tn: number;
      fn: number;
      precision: number;
      recall: number;
      fpr: number;
      f1: number;
    };
    macro: {
      precision: number;
      recall: number;
      fpr: number;
    };
  };
  robustness: {
    source_summary: string;
    source_csv: string;
    rule_id: string;
    logical_rule_id: string;
    total_variants: number;
    positive_variants_count: number;
    hard_negatives_count: number;
    matched_positive_variants: number;
    missed_positive_variants: number;
    matched_negative_variants: number;
    unmatched_negative_variants: number;
    variant_recall: number;
    hard_negative_fpr: number;
    robustness_gap: number;
    category_recalls: {
      formatting: number;
      ioc_payload: number;
      path: number;
      syntax: number;
    };
    hyphen_syntax_subset: {
      variant_count?: number;
      matched_count?: number;
      positives_count?: number;
      matched_positives?: number;
      missed_positives?: number;
      syntax_recall?: number;
      robustness_gap?: number;
      note?: string;
      variant_recall: number;
    };
    failure_taxonomy: Record<string, number>;
    literal_dependency_audit: Record<string, string | number | boolean | string[] | null>;
    baseline_comparison: {
      baseline_id: string;
      baseline_name: string;
      provenance: string;
      description: string;
      status: string;
      tp: number;
      fn: number;
      fp: number;
      tn: number;
      recall: number;
      hard_negative_fpr: number;
      comparison_notes: string;
    } | null;
    variants: Aw08RobustnessVariantRow[];
  };
  splunk_parity: {
    source_path: string;
    splunk_host: string;
    splunk_index: string;
    total_events: number;
    comparable_events: number;
    indeterminate_events: number;
    parity_matches: number;
    mismatches: number;
    errors: number;
    observed_parity_pct: number;
    eventid_constrained_parity_pct: number;
    counterexample_id: string;
    counterexample_detail: string;
    per_case: Array<{ case_id: string; title: string; parity: number; mismatch: number; indeterminate: number }>;
  };
  app44d_suite: {
    source_path: string;
    frozen_files: number;
    regression_passed: number;
    regression_xfail: number;
    xfail_note: string;
    controlled_replay: {
      events: number;
      tp: number;
      fp: number;
      tn: number;
      fn: number;
      f1_pct: number;
      status: string;
    };
    mde_telemetry: {
      inspected: number;
      complete_norm: number;
      complete_pct: number;
      partial_norm: number;
      partial_pct: number;
      ps_match: number;
      schtask_match: number;
      gt_status: string;
    };
  };
}

export interface Aw08UnresolvedItem {
  observation_id: string;
  human_title: string;
  group: string;
  qualified_id: string;
  home_tab: Aw08TabId;
  verification_status: string;
  description: string;
}

export interface Aw08VerificationByExpRow {
  qualified_id: string;
  home_tab: Aw08TabId;
  total: number;
  recalc_confirmed: number;
  derived_counts: number;
  recorded_only: number;
  not_recorded: number;
  discrepant: number;
}

export interface Aw08ArtifactEntry {
  path: string;
  verification_status: string;
  observed_size_bytes: number;
  observed_sha256: string;
  expected_sha256?: string | null;
  expected_hash_source?: string | null;
  expected_size_bytes?: number | null;
  verification_timestamp?: string | null;
  notes?: string | string[] | null;
}

export interface Aw08EvidenceDetail {
  extraction_summary: Aw08ExtractionSummary;
  unresolved_details: Aw08UnresolvedItem[];
  verification_by_experiment: Aw08VerificationByExpRow[];
  artifact_manifest_summary: Aw08ArtifactManifestSummary;
  artifacts: Aw08ArtifactEntry[];
  database_invariant: Aw08DatabaseInvariant;
  ground_truth_gate_parity: Aw08GateParity;
}

export interface Aw08ResearchBundle {
  meta: Aw08BundleMeta;
  overview_reconciliation: Aw08OverviewReconciliation;
  research_question_namespaces: Aw08ResearchQuestionNamespaces;
  experiments: Aw08Experiment[];
  observations: Aw08Observation[];
  detail_records: Aw08DetailRecord[];
  cti_detail: Aw08CtiDetail;
  er_detail: Aw08ErDetail;
  kg_detail: Aw08KgDetail;
  ret_ablation_detail: Aw08RetAblationDetail;
  llm_detail: Aw08LlmDetail;
  rule_engineering_detail: Aw08RuleEngineeringDetail;
  evidence_detail: Aw08EvidenceDetail;
}

export type InspectorTarget =
  | { kind: 'experiment'; id: string; showAllObs?: boolean }
  | { kind: 'observation'; id: string; showAllPeers?: boolean }
  | { kind: 'detail'; id: string }
  | { kind: 'rq'; id: string }
  | { kind: 'artifact'; path: string }
  | { kind: 'default' };

export interface Aw08ChartBarItem {
  id: string;
  label: string;
  value: number | null | undefined;
  displayValue?: string;
  color?: string;
  maxAllowed?: number;
  target?: InspectorTarget;
}

export interface Aw08GroupedBarSeries {
  name: string;
  value: number | null | undefined;
  displayValue?: string;
  color?: string;
  target?: InspectorTarget;
}

export interface Aw08GroupedBarGroup {
  label: string;
  subLabel?: string;
  bars: Aw08GroupedBarSeries[];
}
