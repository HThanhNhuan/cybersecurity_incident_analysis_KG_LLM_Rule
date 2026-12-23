/**
 * Rule generation domain API types.
 * Modeled after backend/api/schemas/generation.py.
 */

export type PipelineStageName =
  | 'CREATED'
  | 'TICKET_INGESTED'
  | 'ENRICHMENT_COMPLETED'
  | 'RETRIEVAL_COMPLETED'
  | 'KG_COMPLETED'
  | 'FUSION_COMPLETED'
  | 'CONTEXT_BUILT'
  | 'DRAFT_GENERATED'
  | 'SPEC_VERIFIED'
  | 'RULE_COMPILED'
  | 'RULE_VALIDATED'
  | 'RULE_READY';

/** Legacy alias retained for backwards-tolerant input parsing */
export type LegacyStageAlias = 'TICKET_ENRICHED' | 'DETECTION_DRAFT_GENERATED';

export type AnyPipelineStageName = PipelineStageName | LegacyStageAlias;

export interface GenerationCreateRequest {
  logical_rule_id?: string | null;
  methodology?: 'task03j_e2_brgdg_v1' | 'legacy_v1';
  provider_mode?: 'ollama' | 'controlled' | null;
  async_exec?: boolean;
}

export interface GenerationStepResponse {
  id: string;
  generation_run_id: string;
  stage_name: PipelineStageName | string;
  step_order: number;
  status: string;
  execution_mode: string;
  duration_ms: number | null;
  source_artifact_path: string | null;
  source_artifact_sha256: string | null;
  step_metadata: Record<string, unknown> | null;
  created_at: string;
}

export interface EvidenceSnapshotResponse {
  id: string;
  generation_run_id: string;
  bundle_id: string | null;
  summary_json: Record<string, unknown>;
  created_at: string;
}

export interface AttackTechniqueItem {
  attack_id?: string;
  technique_name?: string;
  [key: string]: unknown;
}

export interface SelectionConditionItem {
  selection_id?: string;
  field?: string;
  operator?: string;
  value?: unknown;
  evidence_ids?: string[];
  [key: string]: unknown;
}

export interface FilterItem {
  filter_id?: string;
  field?: string;
  operator?: string;
  value?: unknown;
  [key: string]: unknown;
}

export interface DetectionSpecificationResponse {
  id: string;
  generation_run_id: string;
  title: string;
  validation_status: string;
  validated_confidence: number;
  attack_techniques: AttackTechniqueItem[];
  log_source: Record<string, unknown>;
  selection_conditions: SelectionConditionItem[];
  filters: FilterItem[];
  condition: string;
  spec_hash: string;
  generated_at: string;
}

export interface GenerationRunResponse {
  id: string;
  ticket_id: string;
  mode: string;
  status: string;
  /** Final or current stage name. Intentionally wider (string) because backend persists internal variants (e.g. ENRICHMENT_COMPLETED) or dynamic failure markers. */
  current_stage: string;
  research_checkpoint: string;
  authoritative_case_id: string | null;
  generation_architecture: string | null;
  error_code: string | null;
  safe_error_message: string | null;
  started_at: string;
  completed_at: string | null;
  steps: GenerationStepResponse[];
  evidence_snapshot: EvidenceSnapshotResponse | null;
  detection_specification: DetectionSpecificationResponse | null;
  ticket_business_id?: string | null;
  ticket_title?: string | null;
  rule_id?: string | null;
  logical_rule_id?: string | null;
  rule_yaml?: string | null;
}

export interface GenerationRunListResponse {
  items: GenerationRunResponse[];
  total: number;
  limit: number;
  offset: number;
}

