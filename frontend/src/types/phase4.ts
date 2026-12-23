/**
 * Phase 4 Scientific Evidence and Telemetry Domain Types.
 * Modeled after backend/api/schemas/phase4.py and Phase4EvidenceService.
 */

export interface ConstraintDefinition {
  constraint_id: string;
  name: string;
  description: string;
  authoritative_source: string;
}

export interface DerivedConstraintDiagnostic {
  constraint_id: string;
  name: string;
  decision: string;
  evidence_tag: string;
  extracted_message: string;
}

export interface Stage9DiagnosticsResponse {
  generation_run_id: string;
  ticket_id?: string | null;
  stage_status: string;
  execution_mode?: string | null;
  duration_ms?: number | null;
  validation_status?: string | null;
  recorded_validated_confidence?: number | null;
  recalculated_validated_confidence?: number | null;
  confidence_formula_branch?: string | null;
  confidence_factor_decomposition?: Record<string, any> | null;
  validation_messages: string[];
  canonical_constraint_catalog: ConstraintDefinition[];
  criterion_telemetry_availability: string;
  derived_constraint_diagnostics: DerivedConstraintDiagnostic[];
  field_decisions?: Record<string, any>[] | null;
  compilation_gate_decision: string;
  criterion_traces?: Record<string, any>[] | null;
  confidence_trace?: Record<string, any> | null;
  evidence_classification: string;
  scientific_notice: string;
}

export interface PredicateTransformationAlignment {
  component_id: string;
  component_type: string; // 'selection' | 'filter'
  field: string;
  spec_operator: string;
  sigma_modifier?: string | null;
  spec_value: any;
  compiled_sigma_predicate: Record<string, any>;
  aligned_spl_token?: string | null;
  spl_alignment_status: string;
  evidence_ids: string[];
}

export interface SpecificationToSigmaTraceResponse {
  generation_run_id?: string | null;
  detection_specification_id?: string | null;
  rule_record_id?: string | null;
  yaml_rule_id?: string | null;
  logical_rule_id?: string | null;
  rule_version?: number | null;
  specification_status: string;
  specification_title?: string | null;
  sigma_yaml?: string | null;
  translated_spl?: string | null;
  predicate_alignments: PredicateTransformationAlignment[];
  boolean_condition_comparison: Record<string, any>;
  logsource_mapping?: Record<string, any> | null;
  attack_tag_mapping: Record<string, string>[];
  compiler_metadata?: Record<string, any> | null;
  compiler_version?: string | null;
  condition_mapping?: Record<string, any> | null;
  alignment_provenance: string;
  semantic_equivalence_disclaimer: string;
}

export interface ConformanceDimensionDetail {
  dimension_number: number;
  dimension_name: string;
  tool_invoked: string;
  evaluation_scope: string;
  status: string;
  provenance_reference: string;
  details?: Record<string, any> | null;
}

export interface RuleConformanceEvidenceResponse {
  rule_id: string;
  generation_run_id?: string | null;
  logical_rule_id?: string | null;
  conformance_status: string;
  recorded_step_duration_ms?: number | null;
  timing_attribution_note: string;
  dimensions: ConformanceDimensionDetail[];
  validation_issues: Record<string, any>[];
  target_backend: string;
  pipeline: string;
  toolchain_versions?: Record<string, string> | null;
  timing_breakdown_ms?: Record<string, number> | null;
  translated_query?: string | null;
  translation_execution_notice: string;
}

export interface InlineYamlIntegrity {
  present: boolean;
  recomputed_sha256?: string | null;
  stored_sha256?: string | null;
  hash_match?: boolean | null;
  byte_count?: number | null;
  encoding: string;
}

export interface PhysicalArtifactIntegrity {
  path_configured?: string | null;
  is_allowed_root: boolean;
  physical_file_exists: boolean;
  recomputed_sha256?: string | null;
  stored_sha256?: string | null;
  hash_match?: boolean | null;
  byte_count?: number | null;
  storage_kind?: string | null;
  error?: string | null;
}

export interface ArtifactIntegrityResponse {
  rule_id: string;
  logical_rule_id?: string | null;
  version?: number | null;
  generation_run_id?: string | null;
  stored_sha256?: string | null;
  storage_backend?: string | null;
  lifecycle_state?: string | null;
  inline_yaml_integrity: InlineYamlIntegrity;
  physical_artifact_integrity: PhysicalArtifactIntegrity;
  overall_integrity_status: string;
  immutability_notice: string;
}

export interface ScientificExperiment {
  id: string;
  version: string;
  title: string;
  objective: string;
  protocol: string;
  fixture: string;
  sample_size: string;
  headline_result: string;
  raw_evidence: Record<string, any>;
  source_artifact: string;
  scope: string;
  limitations: string;
}
