/**
 * Domain Service for Evidence Resolution and Phase 3 Scientific Trace.
 *
 * Operations:
 * - GET /api/v1/evidence/{evidence_id}
 * - GET /api/v1/generation-runs/{run_id}/evidence/{evidence_id}
 * - GET /api/v1/generation-runs/{run_id}/phase3-scientific-trace
 */

import { api } from '@/api/client';

export interface EvidenceDetailResponse {
  evidence_id: string;
  source_dataset: string;
  source_record_id: string | null;
  evidence_type: string | null;
  title: string | null;
  attack_technique_id: string | null;
  source_description: string | null;
  bounded_text_excerpt: string | null;
  source_url: string | null;
  source_revision: string | null;
  source_file_identifier: string | null;
  source_file_sha256: string | null;
  source_record_sha256: string | null;
  resolution_status: string;
}

export interface RunScopedEvidenceResponse extends EvidenceDetailResponse {
  run_id: string;
  retrieval_status: string;
  retrieval_rank: number | null;
  retrieval_score: number | null;
  exact_match_boost: number | null;
  bm25_score: number | null;
  dense_score: number | null;
  rrf_score: number | null;
  discovered_in_kg: boolean;
  fusion_selection_status: string;
  included_in_context: boolean;
  prompt_injected: boolean;
  cited_in_spec: boolean;
  cited_selectors: string[];
  claim_support_status: string;
  run_recorded_revision: string | null;
}

export interface RetrievalItemTrace {
  evidence_id: string;
  rank: number;
  source_dataset: string;
  retrieval_score: number;
  exact_match: boolean;
  exact_match_boost: number;
  rrf_score: number;
  bm25_score: number | null;
  dense_score: number | null;
  canonical_entity_id: string | null;
  source_url: string | null;
  title: string | null;
  bounded_excerpt: string | null;
}

export interface RetrievalSectionTrace {
  retrieval_status: string;
  retrieved_count: number;
  top_evidence_ids: string[];
  items: RetrievalItemTrace[];
  k_constant: number;
  w_bm25: number;
  w_dense: number;
  exact_boost_constant: number;
}

export interface KGUnselectedCandidate {
  node_id: string;
  label: string;
  relationship: string;
  reason: string;
}

export interface KnowledgeGraphSectionTrace {
  kg_execution_status: string;
  configured: boolean;
  runtime_available: boolean;
  traversal_executed: boolean;
  path_count: number;
  edge_count: number;
  bounded_hop_depth: number;
  discovered_evidence_ids: string[];
  path_explanations: string[];
  traversed_edges: Record<string, any>[];
  unselected_candidates: KGUnselectedCandidate[];
  causal_independence_note: string;
}

export interface ComponentAttribution {
  component_id: string;
  component_type: string;
  field: string | null;
  operator: string | null;
  value: any;
  cited_evidence_ids: string[];
  resolved_excerpts: Record<string, any>[];
  claim_support_status: string;
  recorded_rationale: string | null;
  telemetry_mapping: string | null;
}

export interface EvidenceCoverageSummary {
  eligible_components_count: number;
  cited_components_count: number;
  resolved_citations_count: number;
  claim_supported_count: number;
  coverage_percentage: number;
}

export interface Phase3ScientificTraceResponse {
  run_id: string;
  ticket_id: string;
  ticket_business_id: string | null;
  ticket_title: string | null;
  mode: string;
  run_status: string;
  generation_architecture: string;
  started_at: string | null;
  completed_at: string | null;
  total_duration_ms: number | null;
  incident_summary: Record<string, any>;
  retrieval: RetrievalSectionTrace;
  knowledge_graph: KnowledgeGraphSectionTrace;
  fusion: Record<string, any>;
  context: Record<string, any>;
  llm_draft: Record<string, any>;
  verified_specification: Record<string, any> | null;
  component_attributions: ComponentAttribution[];
  evidence_coverage_summary: EvidenceCoverageSummary;
  prompt_provenance: Record<string, any>;
  verification_handoff: Record<string, any>;
  scientific_limitations: string[];
}

export const evidenceService = {
  /** Resolve global evidence item from catalog/cache */
  async getEvidenceDetail(evidenceId: string): Promise<EvidenceDetailResponse> {
    return api.get<EvidenceDetailResponse>(`/evidence/${encodeURIComponent(evidenceId)}`);
  },

  /** Resolve run-scoped evidence item with complete pipeline lifecycle and scoring attribution */
  async getRunScopedEvidence(runId: string, evidenceId: string): Promise<RunScopedEvidenceResponse> {
    return api.get<RunScopedEvidenceResponse>(
      `/generation-runs/${encodeURIComponent(runId)}/evidence/${encodeURIComponent(evidenceId)}`
    );
  },

  /** Retrieve full Phase 3 Scientific Trace for a generation run */
  async getPhase3ScientificTrace(runId: string): Promise<Phase3ScientificTraceResponse> {
    return api.get<Phase3ScientificTraceResponse>(
      `/generation-runs/${encodeURIComponent(runId)}/phase3-scientific-trace`
    );
  },
};
