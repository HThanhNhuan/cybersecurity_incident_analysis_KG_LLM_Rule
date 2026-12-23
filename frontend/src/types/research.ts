/**
 * Research domain API types (Trace & Controlled Ablation).
 * Modeled after backend/application/research_trace/trace_models.py
 * and backend/application/research_trace/ablation_models.py.
 *
 * Anti-Leakage / Privacy Boundary:
 * - Zero hidden reasoning, zero unexposed model internals, zero private thoughts.
 * - Zero evaluation ground truth leakage.
 */

export interface ST1Trace {
  quality_gate_result: Record<string, unknown>;
  observable_count: number;
  observable_types: string[];
  normalized_observable_summaries: Record<string, unknown>[];
  severity: string;
}

export interface ST2Trace {
  canonical_entity_ids: string[];
  attack_technique_ids: string[];
  query_text: string | null;
  grounded_reference_count: number;
  enrichment_status: string;
}

export interface RetrievalEvidenceItemTrace {
  evidence_id: string;
  source_dataset: string | null;
  source_uri: string | null;
  retrieval_score: number | null;
  canonical_entity_id: string | null;
  rank: number | null;
  exact_match: boolean | null;
  bm25_score: number | null;
  dense_score: number | null;
  rrf_score: number | null;
}

export interface RetrievalTrace {
  retrieval_status: string;
  retrieved_count: number;
  top_evidence_ids: string[];
  evidence_items: RetrievalEvidenceItemTrace[];
}

export interface TraversedEdgeTrace {
  source_node: string;
  relation: string;
  target_node: string;
}

export interface KnowledgeGraphTrace {
  kg_execution_status: string;
  seed_ids: string[];
  candidate_node_ids: string[];
  discovered_evidence_ids: string[];
  path_count: number;
  edge_count: number;
  bounded_hop_depth: number | null;
  path_explanations: string[];
  traversed_edges: TraversedEdgeTrace[];
}

export interface FusionTrace {
  fusion_status: string;
  bundle_id: string | null;
  bundle_hash: string | null;
  supporting_evidence_ids: string[];
  secondary_evidence_ids: string[];
  conflict_information: Record<string, unknown> | null;
  candidate_count: number;
  selected_evidence_count: number;
  provenance_summaries: Record<string, unknown>[];
}

export interface GroundingTrace {
  grounding_status: string;
  required_fields: string[];
  required_log_sources: string[];
}

export interface ContextTrace {
  context_status: string;
  included_evidence_ids: string[];
  selected_evidence_ids?: string[];
  context_selected_evidence_ids?: string[];
  prompt_injected_evidence_ids?: string[];
  kg_triples_injected_count?: number | null;
  kg_prompt_injection_status?: string | null;
  context_fingerprint?: string | null;
  context_object_sha256?: string | null;
  prompt_serialized_sha256?: string | null;
  prompt_text_sha256?: string | null;
  token_budget_estimate?: string | null;
  included_attack_techniques: string[];
  required_fields: string[];
  required_log_sources: string[];
  evidence_item_count: number;
  bounded_token_estimate: string;
}

export interface LLMDraftTrace {
  draft_status: string;
  provider_class: string;
  provider_mode: string;
  model_identifier: string | null;
  draft_generated: boolean;
  draft_title: string | null;
  draft_sha256?: string | null;
  context_fingerprint?: string | null;
  prompt_serialized_sha256?: string | null;
  prompt_text_sha256?: string | null;
  prompt_injected_evidence_ids?: string[];
  draft_artifact_type?: string;
  raw_provider_response_captured?: boolean;
  draft_schema_version?: string;
  draft_evidence_ids: string[];
  draft_attack_technique_ids: string[];
  draft?: Record<string, any> | null;
  validation_status?: string | null;
  verified_spec_id?: string | null;
}

export interface FieldDecisionRecord {
  field: string;
  component_type?: string;
  condition_id?: string | null;
  operator?: string | null;
  value?: any;
  log_source?: string | null;
  decision: 'ACCEPTED' | 'REJECTED' | 'MODIFIED';
  reason: string;
  evidence_ids?: string[];
}

export interface ValidationTrace {
  validation_status: string;
  confidence: number | null;
  validation_issue_count: number;
  public_validation_reasons: string[];
  field_decisions?: FieldDecisionRecord[];
  verified_spec_id?: string | null;
}

export interface SigmaTrace {
  rule_id: string | null;
  logical_rule_id: string | null;
  version: number | null;
  status: string | null;
  sigma_title: string | null;
  sigma_level: string | null;
  sigma_logsource: Record<string, unknown> | null;
  rule_artifact_path: string | null;
}

export interface ConformanceTrace {
  external_validation_status: string;
  parser_status: string;
  schema_status: string;
  error_count: number;
  warning_count: number;
}

export interface FailureTrace {
  last_completed_stage: string | null;
  failed_stage: string | null;
  public_error_code: string | null;
  public_reason: string | null;
}

export interface ResearchIntegrationTrace {
  trace_version: string;
  generation_run_id: string;
  ticket_id: string;
  mode: string;
  generation_architecture: string;
  generation_run_status: string;
  created_at: string;
  st1: ST1Trace;
  st2: ST2Trace;
  retrieval: RetrievalTrace;
  knowledge_graph: KnowledgeGraphTrace;
  fusion: FusionTrace;
  grounding: GroundingTrace;
  context: ContextTrace;
  llm_draft: LLMDraftTrace;
  validation: ValidationTrace;
  sigma: SigmaTrace;
  conformance: ConformanceTrace;
  failure: FailureTrace | null;
}

export interface AblationMetrics {
  retrieved_evidence_count: number;
  unique_evidence_count: number;
  fusion_supporting_evidence_count: number;
  attack_technique_coverage: string[];
  kg_candidate_count: number;
  kg_path_count: number;
  context_evidence_count: number;
  spec_verification_status: string;
  sigma_conformance_status: string;
  generation_completed_status: string;
}

export interface AblationComparison {
  experiment_id: string;
  ticket_fingerprint: string;
  ticket_id: string;
  provider_mode: string;
  flat_run_id: string;
  kg_run_id: string;
  flat_metrics: AblationMetrics;
  kg_metrics: AblationMetrics;
  evidence_difference: Record<string, unknown>;
  scientific_claims_supported: string[];
  scientific_claims_rejected: string[];
  summary: string;
}

export interface AblationQueryParams {
  experiment_id?: string;
}

export interface ScientificDimensionResult {
  dimension: string;
  verdict: string;
  scope: string;
  evidence_summary: string;
}

export interface SigmaLogicComparison {
  pair_classification: string;
  classification_rationale: string;
  logic_equivalence: string;
  flat_detection_fingerprint: string | null;
  kg_detection_fingerprint: string | null;
  flat_normalized_logic: Record<string, any> | null;
  kg_normalized_logic: Record<string, any> | null;
  differences: Record<string, any> | null;
}

export interface ArmRunArchive {
  run_id: string | null;
  ticket_id: string | null;
  status: string | null;
  error_code?: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  steps: Array<{
    step_order: number;
    stage_name: string;
    status: string;
    execution_mode?: string;
    duration_ms: number | null;
    created_at?: string | null;
    step_metadata: Record<string, any>;
  }>;
  retrieval_summary: Record<string, any>;
  kg_expansion_summary: Record<string, any>;
  fusion_summary: Record<string, any>;
  context_summary: Record<string, any>;
  stage8_unverified_draft: Record<string, any> | null;
  stage9_validation: Record<string, any>;
  stage10_sigma_rule: {
    rule_id: string | null;
    logical_rule_id?: string | null;
    title: string | null;
    conformance_status: string;
    sigma_yaml: string | null;
    sigma_yaml_sha256: string | null;
    normalized_detection_logic: Record<string, any> | null;
    detection_fingerprint: string | null;
  };
}

export interface PairedExperimentResult {
  pair_id: string;
  experiment_id: string;
  ticket_id: string;
  cohort: string;
  ticket_title: string;
  ticket_fingerprint: string;
  provider_class: string;
  model_identifier: string;
  provider_mode: string;
  corpus_fingerprint: string;
  kg_snapshot_fingerprint: string;
  upstream_retrieval_identical: boolean;
  flat_run_id: string;
  kg_run_id: string;
  flat_run_live_in_db?: boolean;
  kg_run_live_in_db?: boolean;
  execution_persistence_mode?: string;
  pair_classification: string;
  classification_rationale: string;
  metrics: {
    flat: AblationMetrics;
    kg: AblationMetrics;
  };
  evidence_difference: Record<string, any>;
  context_difference: {
    flat_ordered_context_eids?: string[];
    kg_ordered_context_eids?: string[];
    shared_context_eids: string[];
    kg_only_context_eids: string[];
    flat_only_context_eids: string[];
    kg_only_context_count: number;
  };
  sigma_logic_comparison?: SigmaLogicComparison;
  trace_hierarchy: {
    level_1_kg_executed: boolean;
    level_2_kg_explored_topology: boolean;
    level_3_kg_discovered_evidence: boolean;
    level_4_kg_contributed_to_fusion: boolean;
    level_5_kg_influenced_context_selection: boolean;
    level_6_kg_influenced_specification_citation: boolean | string;
    level_7_kg_influenced_rule_predicate: boolean | string;
  };
  telemetry_evaluation: {
    evaluation_dataset: string;
    status: string;
    labelled_ground_truth_available: boolean;
    labelled_evaluation?: Record<string, any>;
    unlabelled_replay?: Record<string, any>;
    flat_rule_matches: number | null;
    kg_rule_matches: number | null;
    precision_delta?: number | null;
    recall_delta?: number | null;
    f1_delta?: number | null;
    fpr_delta?: number | null;
    notes: string;
  };
  timings: {
    flat_ms: Record<string, number>;
    kg_ms: Record<string, number>;
    flat_total_step_ms?: number;
    kg_total_step_ms?: number;
    total_step_delta_ms?: number;
    flat_missing_stages?: string[];
    kg_missing_stages?: string[];
    pair_total_seconds: number;
  };
  flat_arm_archive?: ArmRunArchive;
  kg_arm_archive?: ArmRunArchive;
  scientific_claims_supported: string[];
  scientific_claims_rejected: string[];
}

export interface AblationSuiteResults {
  suite_name: string;
  milestone: string;
  scientific_validity_version?: string;
  executed_at: string;
  completed_at: string;
  reproducibility_package?: Record<string, any>;
  total_paired_experiments: number;
  successful_pairs_count: number;
  failed_pairs_count: number;
  classification_breakdown: Record<string, number>;
  kg_influence_funnel: Record<string, number>;
  grounded_retrieval_holdout_summary: Record<string, any>;
  latency_statistics?: Record<string, any>;
  controlled_provider_sensitivity_validation?: Record<string, any>;
  scientific_dimensions?: Record<string, ScientificDimensionResult>;
  overall_scientific_verdict: string;
  overall_scientific_rationale: string;
  pairs: PairedExperimentResult[];
}


