import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import NoKgVsKgComparison from '@/components/research/NoKgVsKgComparison.vue';
import FrozenResearchEvidencePanel from '@/components/cases/FrozenResearchEvidencePanel.vue';
import { app44dFrozenEvidence } from '@/data/app44dFrozenEvidence.generated';
import { useResearchStore } from '@/stores/research';
import { ticketService } from '@/services/ticketService';
import type {
  AblationSuiteResults,
  PairedExperimentResult,
  ScientificDimensionResult,
} from '@/types/research';
import {
  validatePairIntegrity,
  getHoldoutEligibility,
  getContextDiffEligibility,
  getSpecDiffEligibility,
  getSigmaAstEligibility,
  getTelemetryEligibility,
  getDetectionAlteredState,
  canClaimPositiveUplift,
  formatTelemetryDelta,
  scanProhibitedCopy,
  CANONICAL_SCIENTIFIC_VERDICTS,
} from '@/utils/kgUpliftPolicy';

// ---------------------------------------------------------------------------
// AUTHORITATIVE FIXTURES (Mirrored from kg_paired_ablation_results.json)
// ---------------------------------------------------------------------------

const mockPairCompletedEvaluated: PairedExperimentResult = {
  pair_id: 'PAIR-TICKET-LLM-001',
  experiment_id: 'EXP-44B-TICKET-LLM-001',
  ticket_id: 'TICKET-LLM-001',
  cohort: 'DIAGNOSTIC_REPLICATION',
  ticket_title: 'Suspicious Encoded PowerShell Execution',
  ticket_fingerprint: '7a67930a86fd5d10769c8a7614e0e6ba9c927d656f467256bab2247d34aa0ffb',
  provider_class: 'RobustAblationControlledLLMProvider',
  model_identifier: 'controlled-ablation-v1',
  provider_mode: 'CONTROLLED_TEST_PROVIDER',
  corpus_fingerprint: '38da8610165f8b60cede57ae823bc057cde4fe2bf565285daa2e44be0529d366',
  kg_snapshot_fingerprint: 'd8b9fcf8758ab9e4309850c8bf32b958a0c49dd8565b0a70c877eefa2e43b4be',
  upstream_retrieval_identical: true,
  flat_run_id: '6775e4ee-9048-4340-862c-b695a21338bd',
  kg_run_id: 'c6ba9a20-02bc-4ffd-bc95-058e2349ecc8',
  flat_run_live_in_db: false,
  kg_run_live_in_db: false,
  execution_persistence_mode: 'ISOLATED_ARCHIVED_SNAPSHOT',
  pair_classification: 'SAME_CONTEXT_SAME_RULE',
  classification_rationale: 'Both Sigma YAML artifacts were parsed and normalized: logsource, selections, filters, operators, and boolean condition are 100% identical, and context evidence slots are identical.',
  metrics: {
    flat: {
      retrieved_evidence_count: 50,
      unique_evidence_count: 50,
      fusion_supporting_evidence_count: 10,
      attack_technique_coverage: ['T1059.001'],
      kg_candidate_count: 0,
      kg_path_count: 0,
      context_evidence_count: 10,
      spec_verification_status: 'VERIFIED',
      sigma_conformance_status: 'CONFORMANCE_VERIFIED',
      generation_completed_status: 'COMPLETED',
    },
    kg: {
      retrieved_evidence_count: 50,
      unique_evidence_count: 50,
      fusion_supporting_evidence_count: 10,
      attack_technique_coverage: ['T1059.001'],
      kg_candidate_count: 16,
      kg_path_count: 13,
      context_evidence_count: 10,
      spec_verification_status: 'VERIFIED',
      sigma_conformance_status: 'CONFORMANCE_VERIFIED',
      generation_completed_status: 'COMPLETED',
    },
  },
  evidence_difference: {
    upstream_retrieval_identical: true,
    retrieval_count: 50,
    delta_kg_candidates: 16,
    delta_kg_paths: 13,
    shared_fusion_evidence_count: 10,
    kg_only_fusion_evidence_count: 0,
    flat_only_fusion_evidence_count: 0,
    shared_evidence_ids: ['ev-01', 'ev-02'],
    kg_only_evidence_ids: [],
  },
  context_difference: {
    flat_ordered_context_eids: ['ev-01', 'ev-02'],
    kg_ordered_context_eids: ['ev-01', 'ev-02'],
    shared_context_eids: ['ev-01', 'ev-02'],
    kg_only_context_eids: [],
    flat_only_context_eids: [],
    kg_only_context_count: 0,
  },
  sigma_logic_comparison: {
    pair_classification: 'SAME_CONTEXT_SAME_RULE',
    classification_rationale: 'Both Sigma YAML artifacts were parsed and normalized.',
    logic_equivalence: 'IDENTICAL_EXECUTABLE_LOGIC',
    flat_detection_fingerprint: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
    kg_detection_fingerprint: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
    flat_normalized_logic: { condition: 'sel_image and sel_cmd' },
    kg_normalized_logic: { condition: 'sel_image and sel_cmd' },
    differences: null,
  },
  trace_hierarchy: {
    level_1_kg_executed: true,
    level_2_kg_explored_topology: true,
    level_3_kg_discovered_evidence: true,
    level_4_kg_contributed_to_fusion: false,
    level_5_kg_influenced_context_selection: false,
    level_6_kg_influenced_specification_citation: false,
    level_7_kg_influenced_rule_predicate: false,
  },
  telemetry_evaluation: {
    evaluation_dataset: 'CONTROLLED_PROCEDURE_DERIVED_FIXTURE (Non-Empirical R5.1A Testbed)',
    status: 'EVALUATED_CONTROLLED_FIXTURE',
    labelled_ground_truth_available: true,
    flat_rule_matches: 3,
    kg_rule_matches: 3,
    precision_delta: 0.0,
    recall_delta: 0.0,
    f1_delta: 0.0,
    fpr_delta: 0.0,
    notes: 'Evaluated both newly compiled rules against 6 controlled procedure-derived fixture events.',
  },
  timings: {
    flat_ms: { RETRIEVAL_COMPLETED: 18, FUSION_COMPLETED: 2, DRAFT_GENERATED: 10, RULE_COMPILED: 3 },
    kg_ms: { RETRIEVAL_COMPLETED: 16, KG_COMPLETED: 1, FUSION_COMPLETED: 2, DRAFT_GENERATED: 9, RULE_COMPILED: 3 },
    pair_total_seconds: 1.5,
  },
  flat_arm_archive: {
    run_id: '6775e4ee-9048-4340-862c-b695a21338bd',
    ticket_id: 'TICKET-LLM-001',
    status: 'COMPLETED',
    error_message: null,
    started_at: '2026-11-16T10:50:43Z',
    completed_at: '2026-11-16T10:50:45Z',
    steps: [],
    retrieval_summary: {},
    kg_expansion_summary: {},
    fusion_summary: {},
    context_summary: {},
    stage8_unverified_draft: null,
    stage9_validation: {},
    stage10_sigma_rule: {
      rule_id: 'rule-flat-001',
      title: 'Suspicious Encoded PowerShell Execution',
      conformance_status: 'CONFORMANCE_VERIFIED',
      sigma_yaml: 'title: Suspicious Encoded PowerShell Execution\nstatus: test',
      sigma_yaml_sha256: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
      normalized_detection_logic: {},
      detection_fingerprint: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
    },
  },
  kg_arm_archive: {
    run_id: 'c6ba9a20-02bc-4ffd-bc95-058e2349ecc8',
    ticket_id: 'TICKET-LLM-001',
    status: 'COMPLETED',
    error_message: null,
    started_at: '2026-11-16T10:50:45Z',
    completed_at: '2026-11-16T10:50:47Z',
    steps: [],
    retrieval_summary: {},
    kg_expansion_summary: {},
    fusion_summary: {},
    context_summary: {},
    stage8_unverified_draft: null,
    stage9_validation: {},
    stage10_sigma_rule: {
      rule_id: 'rule-kg-001',
      title: 'Suspicious Encoded PowerShell Execution',
      conformance_status: 'CONFORMANCE_VERIFIED',
      sigma_yaml: 'title: Suspicious Encoded PowerShell Execution\nstatus: test',
      sigma_yaml_sha256: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
      normalized_detection_logic: {},
      detection_fingerprint: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
    },
  },
  scientific_claims_supported: [],
  scientific_claims_rejected: ['KG-Assisted improves ground-truth detection accuracy.'],
};

const mockPairContextDivergentUnevaluated: PairedExperimentResult = {
  pair_id: 'PAIR-TICKET-LIVE-E2E-002',
  experiment_id: 'EXP-44B-TICKET-LIVE-E2E-002',
  ticket_id: 'TICKET-LIVE-E2E-002',
  cohort: 'OPERATIONAL_E2E',
  ticket_title: 'Lateral Movement via WMI and Remote Process Creation',
  ticket_fingerprint: '8f7d9a1023cba8971234efac9012837481923847562819384756102938475610',
  provider_class: 'RobustAblationControlledLLMProvider',
  model_identifier: 'controlled-ablation-v1',
  provider_mode: 'CONTROLLED_TEST_PROVIDER',
  corpus_fingerprint: '38da8610165f8b60cede57ae823bc057cde4fe2bf565285daa2e44be0529d366',
  kg_snapshot_fingerprint: 'd8b9fcf8758ab9e4309850c8bf32b958a0c49dd8565b0a70c877eefa2e43b4be',
  upstream_retrieval_identical: true,
  flat_run_id: '1a2b3c4d-0000-4000-8000-000000000001',
  kg_run_id: '1a2b3c4d-0000-4000-8000-000000000002',
  flat_run_live_in_db: false,
  kg_run_live_in_db: false,
  execution_persistence_mode: 'ISOLATED_ARCHIVED_SNAPSHOT',
  pair_classification: 'DIFFERENT_CONTEXT_SAME_RULE',
  classification_rationale: 'KG-only evidence displaced 2 context slots, but normalized Sigma detection logic remained identical.',
  metrics: {
    flat: {
      retrieved_evidence_count: 50,
      unique_evidence_count: 50,
      fusion_supporting_evidence_count: 8,
      attack_technique_coverage: ['T1047'],
      kg_candidate_count: 0,
      kg_path_count: 0,
      context_evidence_count: 10,
      spec_verification_status: 'VERIFIED',
      sigma_conformance_status: 'CONFORMANCE_VERIFIED',
      generation_completed_status: 'COMPLETED',
    },
    kg: {
      retrieved_evidence_count: 50,
      unique_evidence_count: 50,
      fusion_supporting_evidence_count: 10,
      attack_technique_coverage: ['T1047'],
      kg_candidate_count: 24,
      kg_path_count: 18,
      context_evidence_count: 10,
      spec_verification_status: 'VERIFIED',
      sigma_conformance_status: 'CONFORMANCE_VERIFIED',
      generation_completed_status: 'COMPLETED',
    },
  },
  evidence_difference: {
    upstream_retrieval_identical: true,
    retrieval_count: 50,
    delta_kg_candidates: 24,
    delta_kg_paths: 18,
    shared_fusion_evidence_count: 8,
    kg_only_fusion_evidence_count: 2,
    flat_only_fusion_evidence_count: 2,
    shared_evidence_ids: ['ev-shared-1', 'ev-shared-2'],
    kg_only_evidence_ids: ['kg-slot-9', 'kg-slot-10'],
  },
  context_difference: {
    flat_ordered_context_eids: ['ev-shared-1', 'ev-shared-2', 'flat-slot-9', 'flat-slot-10'],
    kg_ordered_context_eids: ['ev-shared-1', 'ev-shared-2', 'kg-slot-9', 'kg-slot-10'],
    shared_context_eids: ['ev-shared-1', 'ev-shared-2'],
    kg_only_context_eids: ['kg-slot-9', 'kg-slot-10'],
    flat_only_context_eids: ['flat-slot-9', 'flat-slot-10'],
    kg_only_context_count: 2,
  },
  sigma_logic_comparison: {
    pair_classification: 'DIFFERENT_CONTEXT_SAME_RULE',
    classification_rationale: 'Normalized logic identical despite 2 KG-only context slots.',
    logic_equivalence: 'IDENTICAL_EXECUTABLE_LOGIC',
    flat_detection_fingerprint: '9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff',
    kg_detection_fingerprint: '9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff',
    flat_normalized_logic: { condition: 'selection' },
    kg_normalized_logic: { condition: 'selection' },
    differences: null,
  },
  trace_hierarchy: {
    level_1_kg_executed: true,
    level_2_kg_explored_topology: true,
    level_3_kg_discovered_evidence: true,
    level_4_kg_contributed_to_fusion: true,
    level_5_kg_influenced_context_selection: true,
    level_6_kg_influenced_specification_citation: false,
    level_7_kg_influenced_rule_predicate: false,
  },
  telemetry_evaluation: {
    evaluation_dataset: 'deviceprocessevents.jsonl (MDE Unlabelled Cache)',
    status: 'DETECTION_EFFECTIVENESS_NOT_EVALUATED',
    labelled_ground_truth_available: false,
    flat_rule_matches: 0,
    kg_rule_matches: 0,
    precision_delta: null,
    recall_delta: null,
    f1_delta: null,
    fpr_delta: null,
    notes: 'Operational tickets lack labelled enterprise telemetry. Unlabelled replay yielded 0 matches in both arms.',
  },
  timings: {
    flat_ms: { RETRIEVAL_COMPLETED: 20, FUSION_COMPLETED: 2, DRAFT_GENERATED: 11, RULE_COMPILED: 3 },
    kg_ms: { RETRIEVAL_COMPLETED: 17, KG_COMPLETED: 1, FUSION_COMPLETED: 3, DRAFT_GENERATED: 10, RULE_COMPILED: 3 },
    pair_total_seconds: 1.6,
  },
  flat_arm_archive: {
    run_id: '1a2b3c4d-0000-4000-8000-000000000001',
    ticket_id: 'TICKET-LIVE-E2E-002',
    status: 'COMPLETED',
    error_message: null,
    started_at: '2026-11-16T10:50:47Z',
    completed_at: '2026-11-16T10:50:49Z',
    steps: [],
    retrieval_summary: {},
    kg_expansion_summary: {},
    fusion_summary: {},
    context_summary: {},
    stage8_unverified_draft: null,
    stage9_validation: {},
    stage10_sigma_rule: {
      rule_id: 'rule-flat-002',
      title: 'Lateral Movement via WMI',
      conformance_status: 'CONFORMANCE_VERIFIED',
      sigma_yaml: 'title: Lateral Movement via WMI\nstatus: test',
      sigma_yaml_sha256: '9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff',
      normalized_detection_logic: {},
      detection_fingerprint: '9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff',
    },
  },
  kg_arm_archive: {
    run_id: '1a2b3c4d-0000-4000-8000-000000000002',
    ticket_id: 'TICKET-LIVE-E2E-002',
    status: 'COMPLETED',
    error_message: null,
    started_at: '2026-11-16T10:50:49Z',
    completed_at: '2026-11-16T10:50:51Z',
    steps: [],
    retrieval_summary: {},
    kg_expansion_summary: {},
    fusion_summary: {},
    context_summary: {},
    stage8_unverified_draft: null,
    stage9_validation: {},
    stage10_sigma_rule: {
      rule_id: 'rule-kg-002',
      title: 'Lateral Movement via WMI',
      conformance_status: 'CONFORMANCE_VERIFIED',
      sigma_yaml: 'title: Lateral Movement via WMI\nstatus: test',
      sigma_yaml_sha256: '9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff',
      normalized_detection_logic: {},
      detection_fingerprint: '9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff',
    },
  },
  scientific_claims_supported: [],
  scientific_claims_rejected: [],
};

const mockPairBothFailed: PairedExperimentResult = {
  pair_id: 'PAIR-TICKET-ST2-002',
  experiment_id: 'EXP-44B-TICKET-ST2-002',
  ticket_id: 'TICKET-ST2-002',
  cohort: 'DIAGNOSTIC_FAILURE_MODE',
  ticket_title: 'Command and Control Beaconing via HTTP',
  ticket_fingerprint: 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899',
  provider_class: 'RobustAblationControlledLLMProvider',
  model_identifier: 'controlled-ablation-v1',
  provider_mode: 'CONTROLLED_TEST_PROVIDER',
  corpus_fingerprint: '38da8610165f8b60cede57ae823bc057cde4fe2bf565285daa2e44be0529d366',
  kg_snapshot_fingerprint: 'd8b9fcf8758ab9e4309850c8bf32b958a0c49dd8565b0a70c877eefa2e43b4be',
  upstream_retrieval_identical: true,
  flat_run_id: 'fa110000-0000-4000-8000-000000000001',
  kg_run_id: 'fa110000-0000-4000-8000-000000000002',
  flat_run_live_in_db: false,
  kg_run_live_in_db: false,
  execution_persistence_mode: 'ISOLATED_ARCHIVED_SNAPSHOT',
  pair_classification: 'BOTH_ARMS_FAILED',
  classification_rationale: 'Both arms failed Stage 9 verification due to ungrounded network fields.',
  metrics: {
    flat: {
      retrieved_evidence_count: 50,
      unique_evidence_count: 50,
      fusion_supporting_evidence_count: 5,
      attack_technique_coverage: ['T1071.001'],
      kg_candidate_count: 0,
      kg_path_count: 0,
      context_evidence_count: 10,
      spec_verification_status: 'NEEDS_REVISION',
      sigma_conformance_status: 'NOT_COMPILED',
      generation_completed_status: 'FAILED',
    },
    kg: {
      retrieved_evidence_count: 50,
      unique_evidence_count: 50,
      fusion_supporting_evidence_count: 5,
      attack_technique_coverage: ['T1071.001'],
      kg_candidate_count: 30,
      kg_path_count: 20,
      context_evidence_count: 10,
      spec_verification_status: 'NEEDS_REVISION',
      sigma_conformance_status: 'NOT_COMPILED',
      generation_completed_status: 'FAILED',
    },
  },
  evidence_difference: {
    upstream_retrieval_identical: true,
    retrieval_count: 50,
    delta_kg_candidates: 30,
    delta_kg_paths: 20,
    shared_fusion_evidence_count: 10,
    kg_only_fusion_evidence_count: 0,
    flat_only_fusion_evidence_count: 0,
    shared_evidence_ids: ['ev-fail-1'],
    kg_only_evidence_ids: [],
  },
  context_difference: {
    shared_context_eids: ['ev-fail-1'],
    kg_only_context_eids: [],
    flat_only_context_eids: [],
    kg_only_context_count: 0,
  },
  sigma_logic_comparison: {
    pair_classification: 'BOTH_ARMS_FAILED',
    classification_rationale: 'Both arms failed Stage 9 validation.',
    logic_equivalence: 'BOTH_ARMS_FAILED_STAGE9_VALIDATION',
    flat_detection_fingerprint: null,
    kg_detection_fingerprint: null,
    flat_normalized_logic: null,
    kg_normalized_logic: null,
    differences: null,
  },
  trace_hierarchy: {
    level_1_kg_executed: true,
    level_2_kg_explored_topology: true,
    level_3_kg_discovered_evidence: true,
    level_4_kg_contributed_to_fusion: false,
    level_5_kg_influenced_context_selection: false,
    level_6_kg_influenced_specification_citation: false,
    level_7_kg_influenced_rule_predicate: false,
  },
  telemetry_evaluation: {
    evaluation_dataset: 'NOT_APPLICABLE',
    status: 'DETECTION_EFFECTIVENESS_NOT_EVALUATED',
    labelled_ground_truth_available: false,
    flat_rule_matches: null,
    kg_rule_matches: null,
    precision_delta: null,
    recall_delta: null,
    f1_delta: null,
    fpr_delta: null,
    notes: 'STAGE9_VALIDATION_FAILED: Both arms failed validation; rule compilation not reached.',
  },
  timings: {
    flat_ms: { RETRIEVAL_COMPLETED: 19, FUSION_COMPLETED: 2, DRAFT_GENERATED: 7 },
    kg_ms: { RETRIEVAL_COMPLETED: 18, KG_COMPLETED: 1, FUSION_COMPLETED: 2, DRAFT_GENERATED: 7 },
    pair_total_seconds: 0.9,
  },
  scientific_claims_supported: [],
  scientific_claims_rejected: [],
};

const mockScientificDimensions: Record<string, ScientificDimensionResult> = {
  RETRIEVAL_EFFECTIVENESS: {
    dimension: 'RETRIEVAL_EFFECTIVENESS',
    verdict: 'MEASURABLE_REGRESSION',
    scope: 'Reused Frozen KG-EVAL-1.1 Holdout Benchmark (N=10 queries, human-adjudicated)',
    evidence_summary: 'Mean P@10 dropped from 0.23 to 0.21 (delta=-0.02), and Mean R@10 dropped from 0.8 to 0.7833 (delta=-0.0167).',
  },
  KG_FUSION_CONTRIBUTION: {
    dimension: 'KG_FUSION_CONTRIBUTION',
    verdict: 'INSUFFICIENT_EVIDENCE',
    scope: 'Fresh Paired Generation Suite (N=10 pairs, Stage 5-6)',
    evidence_summary: 'KG candidate survival in 1/10 pairs is insufficient to establish beneficial fusion quality.',
  },
  CONTEXT_SELECTION_EFFECT: {
    dimension: 'CONTEXT_SELECTION_EFFECT',
    verdict: 'INSUFFICIENT_EVIDENCE',
    scope: 'Fresh Paired Generation Suite (N=10 pairs, Stage 7 Top-10 Context Budget)',
    evidence_summary: 'Top-10 context slots were identical in 9/10 pairs and changed in 1/10 pair.',
  },
  SPECIFICATION_EFFECT: {
    dimension: 'SPECIFICATION_EFFECT',
    verdict: 'NO_OBSERVED_DIFFERENCE',
    scope: 'Fresh Paired Generation Suite (N=10 pairs, Stage 8-9 under Controlled Provider)',
    evidence_summary: 'Stage 9 verification status was identical in 10/10 pairs (7 VERIFIED, 3 NEEDS_REVISION).',
  },
  SIGMA_DETECTION_LOGIC_EFFECT: {
    dimension: 'SIGMA_DETECTION_LOGIC_EFFECT',
    verdict: 'NO_OBSERVED_DIFFERENCE',
    scope: 'Fresh Paired Generation Suite (N=7/10 compiled pairs, Normalized YAML AST)',
    evidence_summary: 'Across all 7/10 successfully compiled pairs, normalized Sigma detection logic was 100% identical.',
  },
  EMPIRICAL_DETECTION_EFFECTIVENESS: {
    dimension: 'EMPIRICAL_DETECTION_EFFECTIVENESS',
    verdict: 'INSUFFICIENT_EVIDENCE',
    scope: '2/10 Controlled Fixtures Evaluated; 6/10 Unlabelled MDE Replays; 8/10 Not Evaluated for Labelled Metrics',
    evidence_summary: '8/10 pairs are DETECTION_EFFECTIVENESS_NOT_EVALUATED; 2/10 diagnostic pairs evaluated on fixtures had identical rules and 0.0 delta.',
  },
  LATENCY_OVERHEAD: {
    dimension: 'LATENCY_OVERHEAD',
    verdict: 'INSUFFICIENT_EVIDENCE',
    scope: 'Persisted generation_steps.duration_ms (N=10 pairs / 20 runs)',
    evidence_summary: 'INSUFFICIENT_EVIDENCE for causal overall pipeline latency regression due to fixed-AB execution-order confound.',
  },
};

const mockSuiteResults: AblationSuiteResults = {
  suite_name: 'APP-4.4B Knowledge Graph Paired Ablation Evaluation',
  milestone: 'APP-4.4B',
  scientific_validity_version: 'APP-4.4B-RECONCILIATION-FINAL',
  executed_at: '2026-11-16T10:50:43.717649+00:00',
  completed_at: '2026-11-16T10:50:58.860784+00:00',
  total_paired_experiments: 10,
  successful_pairs_count: 7,
  failed_pairs_count: 3,
  classification_breakdown: {
    SAME_CONTEXT_SAME_RULE: 6,
    BOTH_ARMS_FAILED: 3,
    DIFFERENT_CONTEXT_SAME_RULE: 1,
  },
  kg_influence_funnel: {
    level_1_kg_executed: 10,
    level_2_kg_explored_topology: 10,
    level_3_kg_discovered_evidence: 10,
    level_4_kg_contributed_to_fusion: 1,
    level_5_kg_influenced_context_selection: 1,
    level_6_kg_influenced_specification_citation: 0,
    level_7_kg_influenced_rule_predicate: 0,
  },
  grounded_retrieval_holdout_summary: {
    status: 'EVALUATED',
    provenance_type: 'REUSED_FROZEN_RESEARCH_EVIDENCE',
    source_experiment: 'KG-EVAL-1.1: Leakage-Controlled Staged Comparative Evaluation',
    total_queries: 10,
    improved_queries: 0,
    unchanged_queries: 9,
    degraded_queries: 1,
    flat_mean_precision_at_10: 0.23,
    kg_mean_precision_at_10: 0.21,
    delta_mean_precision_at_10: -0.02,
    flat_mean_recall_at_10: 0.8,
    kg_mean_recall_at_10: 0.7833,
    delta_mean_recall_at_10: -0.0167,
    per_query_verified: true,
  },
  controlled_provider_sensitivity_validation: {
    sensitivity_verdict: 'PREDICATE_INSENSITIVE_TICKET_DERIVED_CONTROLLED_PROVIDER',
    scientific_limitation_statement: 'RobustAblationControlledLLMProvider derives selection_conditions deterministically from ticket text and cites only slot-0 evidence.',
    measured_sensitivity: {
      predicate_sensitive_to_additional_relevant_evidence: false,
      predicate_resistant_to_unrelated_evidence: true,
      predicate_sensitive_to_first_slot_swap: false,
      citation_sensitive_to_non_first_evidence: false,
      citation_sensitive_to_first_slot_swap: true,
      attack_metadata_sensitive_to_grounded_attacks: true,
    },
  },
  scientific_dimensions: mockScientificDimensions,
  overall_scientific_verdict: 'MIXED_BY_METRIC',
  overall_scientific_rationale: 'Dimension-specific scientific synthesis yields MIXED_BY_METRIC.',
  pairs: [
    mockPairCompletedEvaluated,
    mockPairContextDivergentUnevaluated,
    mockPairBothFailed,
  ],
};

// ---------------------------------------------------------------------------
// TEST SUITE: APP-4.4E / E3-B6 KG UPLIFT POLICY & REGRESSION INTEGRITY
// ---------------------------------------------------------------------------

describe('APP-4.4E / E3-B6 — KG Uplift Policy & Regression Verification', () => {
  let pinia: ReturnType<typeof createPinia>;
  let router: ReturnType<typeof createRouter>;

  beforeEach(() => {
    pinia = createPinia();
    setActivePinia(pinia);
    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/research', component: { template: '<div>Research</div>' } },
        { path: '/runs/:runId', name: 'generation-run-detail', component: { template: '<div>Run</div>' } },
        { path: '/research/traces/:runId', name: 'research-trace-detail', component: { template: '<div>Trace</div>' } },
      ],
    });
    vi.spyOn(ticketService, 'getAblationResults').mockResolvedValue(mockSuiteResults);
  });

  // -------------------------------------------------------------------------
  // 1. REAL B5 PREDECESSOR NON-REGRESSION (B6-F02)
  // -------------------------------------------------------------------------
  it('1. Predecessor B5 Non-Regression: FrozenResearchEvidencePanel mounts cleanly and verifies snapshot invariants', async () => {
    const wrapper = mount(FrozenResearchEvidencePanel, {
      props: { caseId: 'case_01_powershell_encoded' },
    });
    await flushPromises();

    expect(wrapper.exists()).toBe(true);
    // Non-live disclaimer and frozen badge remain visible
    expect(wrapper.text()).toContain('FROZEN');
    expect(wrapper.text()).toContain('Recorded research artifact. Not a live run.');
    expect(wrapper.text()).toContain('MANIFEST V2 • 72 ARTIFACTS');
    expect(wrapper.text()).toContain('Controlled benchmark evaluation; does not imply live SIEM connectivity');

    // Retains exactly three canonical cases in frozen dataset
    const caseIds = Object.keys(app44dFrozenEvidence.cases);
    expect(caseIds).toHaveLength(3);
    expect(caseIds).toContain('case_01_powershell_encoded');
    expect(caseIds).toContain('case_02_scheduled_task');
    expect(caseIds).toContain('case_03_c2_network_connection');

    // Recorded replay metrics remain intact (6 controlled fixture events, F1 1.0)
    const case1 = app44dFrozenEvidence.cases.case_01_powershell_encoded;
    expect(case1.replay_metrics.f1_score).toBe(1.0);
    expect(case1.replay_metrics.total_events).toBe(6);
    expect(case1.source_provenance.sigma_sha256).toMatch(/^[a-f0-9]{64}$/);
  });

  // -------------------------------------------------------------------------
  // 2. FAILED ARMS NEVER DISPLAYED AS IDENTICAL RULES (B6-F04)
  // -------------------------------------------------------------------------
  it('2. Predicate Equivalence Disambiguation: Failed arms display UNAVAILABLE, never Identical Logic', async () => {
    // Both arms failed state evaluation
    const bothFailedState = getDetectionAlteredState(mockPairBothFailed);
    expect(bothFailedState.label).toBe('UNAVAILABLE (Both Arms Failed)');
    expect(bothFailedState.cssClass).toBe('text-rose');
    expect(bothFailedState.label).not.toContain('Identical');

    // One arm failed state evaluation
    const oneArmFailedPair: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      pair_classification: 'ONE_ARM_FAILED',
      metrics: {
        ...mockPairCompletedEvaluated.metrics,
        flat: {
          ...mockPairCompletedEvaluated.metrics.flat,
          generation_completed_status: 'FAILED',
        },
      },
    };
    const oneArmFailedState = getDetectionAlteredState(oneArmFailedPair);
    expect(oneArmFailedState.label).toBe('UNAVAILABLE (One Arm Failed)');
    expect(oneArmFailedState.cssClass).toBe('text-amber');
    expect(oneArmFailedState.label).not.toContain('Identical');

    // Identical compiled rules evaluation
    const identicalState = getDetectionAlteredState(mockPairCompletedEvaluated);
    expect(identicalState.label).toBe('NO (Identical Logic)');
    expect(identicalState.cssClass).toBe('text-emerald');

    // Diverged compiled rules evaluation (consistent divergence across fingerprints, AST logic, and trace)
    const divergedPair: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      sigma_logic_comparison: {
        ...mockPairCompletedEvaluated.sigma_logic_comparison!,
        logic_equivalence: 'DIVERGENT_PREDICATE_LOGIC',
        flat_detection_fingerprint: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
        kg_detection_fingerprint: '4c9fd8e1e1f39f7898736fc0e3c28b13807d0d92201cd2046b255f659922e4da',
      },
      trace_hierarchy: {
        ...mockPairCompletedEvaluated.trace_hierarchy,
        level_7_kg_influenced_rule_predicate: true,
      },
    };
    const divergedState = getDetectionAlteredState(divergedPair);
    expect(divergedState.label).toBe('YES (Diverged)');
    expect(divergedState.cssClass).toBe('text-amber');
    expect(divergedState.status).toBe('DIVERGED');

    // Contradiction 1: Predicate trace claims diverged (level_7=true) but fingerprints & logic equivalence are identical
    const contradictoryAlteredPair: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      trace_hierarchy: {
        ...mockPairCompletedEvaluated.trace_hierarchy,
        level_7_kg_influenced_rule_predicate: true,
      },
    };
    const contradictoryAlteredState = getDetectionAlteredState(contradictoryAlteredPair);
    expect(contradictoryAlteredState.label).toContain('UNAVAILABLE (Contradictory Logic Evidence');
    expect(contradictoryAlteredState.status).toBe('UNAVAILABLE');

    // Contradiction 2: Predicate trace claims unaltered (level_7=false) but fingerprints differ
    const conflictingFpPair: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      sigma_logic_comparison: {
        ...mockPairCompletedEvaluated.sigma_logic_comparison!,
        flat_detection_fingerprint: '3b8fc7d0d0f28e6787625eb9e2b17a02796c9c81190bc1f3fa144e548811d3c9',
        kg_detection_fingerprint: '4c9fd8e1e1f39f7898736fc0e3c28b13807d0d92201cd2046b255f659922e4da',
        logic_equivalence: 'IDENTICAL_EXECUTABLE_LOGIC',
      },
    };
    const conflictingFpState = getDetectionAlteredState(conflictingFpPair);
    expect(conflictingFpState.label).toContain('UNAVAILABLE (Contradictory Logic Evidence');
    expect(conflictingFpState.status).toBe('UNAVAILABLE');

    // Rendered DOM test with BOTH_ARMS_FAILED pair
    const store = useResearchStore();
    store.suiteResults = mockSuiteResults;
    store.selectedPairId = 'PAIR-TICKET-ST2-002';

    const wrapper = mount(NoKgVsKgComparison, {
      global: { plugins: [pinia, router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const alteredCell = wrapper.find('[data-testid="detection-logic-altered-val"]');
    expect(alteredCell.exists()).toBe(true);
    expect(alteredCell.text()).toBe('UNAVAILABLE (Both Arms Failed)');
    expect(alteredCell.text()).not.toContain('Identical');
    expect(alteredCell.classes()).toContain('text-rose');
  });

  // -------------------------------------------------------------------------
  // 3. MISSING AND MALFORMED PROVENANCE (B6-F06)
  // -------------------------------------------------------------------------
  it('3. Fail-Closed Provenance: Missing or invalid provenance renders null notice, not fabricated label', async () => {
    // Missing provenance rejects holdout eligibility
    const summaryNoProv = {
      ...mockSuiteResults.grounded_retrieval_holdout_summary,
      provenance_type: undefined,
    };
    const eligNoProv = getHoldoutEligibility(summaryNoProv);
    expect(eligNoProv.eligible).toBe(false);
    expect(eligNoProv.reason).toContain('provenance type missing or unverified');

    // Empty string provenance rejects holdout eligibility
    const summaryEmptyProv = {
      ...mockSuiteResults.grounded_retrieval_holdout_summary,
      provenance_type: '   ',
    };
    const eligEmptyProv = getHoldoutEligibility(summaryEmptyProv);
    expect(eligEmptyProv.eligible).toBe(false);

    // UI mount test confirms explicit missing-provenance rendering
    const store = useResearchStore();
    store.suiteResults = {
      ...mockSuiteResults,
      grounded_retrieval_holdout_summary: summaryNoProv as any,
    };

    const wrapper = mount(NoKgVsKgComparison, {
      global: { plugins: [pinia, router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    // Ineligible holdout panel renders reason notice
    const unavailPanel = wrapper.find('[data-testid="holdout-unavailable-panel"]');
    expect(unavailPanel.exists()).toBe(true);
    expect(unavailPanel.text()).toContain('Holdout provenance type missing or unverified');
    expect(wrapper.text()).not.toContain('REUSED_FROZEN_RESEARCH_EVIDENCE');

    // Inconsistent holdout verdict rejection
    const summaryInconsistentVerdict = {
      ...mockSuiteResults.grounded_retrieval_holdout_summary,
      flat_mean_precision_at_10: 0.23,
      kg_mean_precision_at_10: 0.21,
      delta_mean_precision_at_10: -0.02,
      flat_mean_recall_at_10: 0.80,
      kg_mean_recall_at_10: 0.7833,
      delta_mean_recall_at_10: -0.0167,
      degraded_queries: 1,
      improved_queries: 0,
      verdict: 'MEASURABLE_IMPROVEMENT', // Inconsistent with negative deltas
    };
    const eligInconsistent = getHoldoutEligibility(summaryInconsistentVerdict);
    expect(eligInconsistent.eligible).toBe(false);
    expect(eligInconsistent.reason).toContain('Holdout metrics inconsistent with scientific verdict');

    // Zero-delta holdout correctly produces NO_OBSERVED_DIFFERENCE (not unconditionally MEASURABLE_REGRESSION)
    const summaryZeroDelta = {
      ...mockSuiteResults.grounded_retrieval_holdout_summary,
      flat_mean_precision_at_10: 0.25,
      kg_mean_precision_at_10: 0.25,
      delta_mean_precision_at_10: 0.0,
      flat_mean_recall_at_10: 0.80,
      kg_mean_recall_at_10: 0.80,
      delta_mean_recall_at_10: 0.0,
      degraded_queries: 0,
      improved_queries: 0,
      verdict: undefined,
    };
    const eligZeroDelta = getHoldoutEligibility(summaryZeroDelta);
    expect(eligZeroDelta.eligible).toBe(true);
    expect(eligZeroDelta.verdict).toBe('NO_OBSERVED_DIFFERENCE');
  });

  // -------------------------------------------------------------------------
  // 4. MISSING OR CONTRADICTORY ARCHIVE IDS (B6-F03 / B6-F05)
  // -------------------------------------------------------------------------
  it('4. Arm Archive Concordance: Detects contradictory or mismatched arm archive IDs', () => {
    // Mismatched flat archive run_id
    const badFlatRunArchive: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      flat_arm_archive: {
        ...mockPairCompletedEvaluated.flat_arm_archive!,
        run_id: 'mismatched-run-uuid',
      },
    };
    const res1 = validatePairIntegrity(badFlatRunArchive);
    expect(res1.valid).toBe(false);
    expect(res1.reasons.some((r) => r.includes('Flat arm archive run_id does not match'))).toBe(true);

    // Mismatched kg archive run_id
    const badKgRunArchive: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      kg_arm_archive: {
        ...mockPairCompletedEvaluated.kg_arm_archive!,
        run_id: 'mismatched-kg-run-uuid',
      },
    };
    const res2 = validatePairIntegrity(badKgRunArchive);
    expect(res2.valid).toBe(false);
    expect(res2.reasons.some((r) => r.includes('KG arm archive run_id does not match'))).toBe(true);

    // Mismatched flat archive ticket_id
    const badFlatTicketArchive: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      flat_arm_archive: {
        ...mockPairCompletedEvaluated.flat_arm_archive!,
        ticket_id: 'TICKET-OTHER-999',
      },
    };
    const res3 = validatePairIntegrity(badFlatTicketArchive);
    expect(res3.valid).toBe(false);
    expect(res3.reasons.some((r) => r.includes('Flat arm archive ticket_id does not match'))).toBe(true);

    // Conflicting ticket IDs between flat and KG archives
    const conflictingArchives: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      flat_arm_archive: {
        ...mockPairCompletedEvaluated.flat_arm_archive!,
        ticket_id: 'TICKET-ARM-A',
      },
      kg_arm_archive: {
        ...mockPairCompletedEvaluated.kg_arm_archive!,
        ticket_id: 'TICKET-ARM-B',
      },
    };
    const res4 = validatePairIntegrity(conflictingArchives);
    expect(res4.valid).toBe(false);
    expect(res4.reasons.some((r) => r.includes('conflicting ticket identifiers'))).toBe(true);
  });

  // -------------------------------------------------------------------------
  // 5. INVALID FINGERPRINTS (B6-F05)
  // -------------------------------------------------------------------------
  it('5. Fingerprint Format Validation: Enforces strict 64-char hex SHA-256 validation', () => {
    // Non-hex corpus fingerprint
    const badCorpusFp = { ...mockPairCompletedEvaluated, corpus_fingerprint: 'not-a-valid-sha256' };
    const res1 = validatePairIntegrity(badCorpusFp);
    expect(res1.valid).toBe(false);
    expect(res1.reasons.some((r) => r.includes('malformed corpus fingerprint'))).toBe(true);

    // Non-hex KG snapshot fingerprint
    const badKgFp = { ...mockPairCompletedEvaluated, kg_snapshot_fingerprint: '0123456789abcdef_short' };
    const res2 = validatePairIntegrity(badKgFp);
    expect(res2.valid).toBe(false);
    expect(res2.reasons.some((r) => r.includes('malformed KG snapshot fingerprint'))).toBe(true);

    // Malformed ticket fingerprint
    const badTicketFp = { ...mockPairCompletedEvaluated, ticket_fingerprint: 'invalid_ticket_fp' };
    const res3 = validatePairIntegrity(badTicketFp);
    expect(res3.valid).toBe(false);
    expect(res3.reasons.some((r) => r.includes('Malformed ticket fingerprint'))).toBe(true);
  });

  // -------------------------------------------------------------------------
  // 6. CONTRACT-GROUNDED COHORT & PAIR INCOMPATIBILITY
  // -------------------------------------------------------------------------
  it('6. Pair Incompatibility Guard: Rejects missing cohort, ticket ID, or arm identifiers', () => {
    // Missing cohort
    const noCohort = { ...mockPairCompletedEvaluated, cohort: '' };
    expect(validatePairIntegrity(noCohort).valid).toBe(false);

    // Missing ticket_id
    const noTicket = { ...mockPairCompletedEvaluated, ticket_id: '' };
    expect(validatePairIntegrity(noTicket).valid).toBe(false);

    // Missing flat_run_id
    const noFlatRun = { ...mockPairCompletedEvaluated, flat_run_id: '' };
    expect(validatePairIntegrity(noFlatRun).valid).toBe(false);

    // Missing kg_run_id
    const noKgRun = { ...mockPairCompletedEvaluated, kg_run_id: '' };
    expect(validatePairIntegrity(noKgRun).valid).toBe(false);
  });

  // -------------------------------------------------------------------------
  // 7. FIVE-TIER ELIGIBILITY PRESERVATION
  // -------------------------------------------------------------------------
  it('7. Five-Tier Independent Eligibility: Decoupled evaluation across holdout, context, spec, AST, and telemetry', () => {
    // Tier 1: Holdout summary
    const holdoutElig = getHoldoutEligibility(mockSuiteResults.grounded_retrieval_holdout_summary);
    expect(holdoutElig.tier).toBe(1);
    expect(holdoutElig.eligible).toBe(true);
    expect(holdoutElig.verdict).toBe('MEASURABLE_REGRESSION');

    // Tier 2: Context differences
    const ctxElig = getContextDiffEligibility(mockPairCompletedEvaluated);
    expect(ctxElig.tier).toBe(2);
    expect(ctxElig.eligible).toBe(true);
    expect(ctxElig.sharedCount).toBe(2);

    // Tier 3: Specification differences
    const specElig = getSpecDiffEligibility(mockPairCompletedEvaluated);
    expect(specElig.tier).toBe(3);
    expect(specElig.eligible).toBe(true);
    expect(specElig.flatStatus).toBe('VERIFIED');

    // Tier 4: Sigma AST logic
    const astElig = getSigmaAstEligibility(mockPairCompletedEvaluated);
    expect(astElig.tier).toBe(4);
    expect(astElig.eligible).toBe(true);

    // Tier 5: Telemetry detection effectiveness (authorized evaluated status)
    const telElig = getTelemetryEligibility(mockPairCompletedEvaluated);
    expect(telElig.tier).toBe(5);
    expect(telElig.eligible).toBe(true);
    expect(telElig.displayDeltas).toBe(true);

    // Unknown telemetry evaluation status with finite metrics (suppresses deltas)
    const pairUnknownStatus: PairedExperimentResult = {
      ...mockPairCompletedEvaluated,
      telemetry_evaluation: {
        ...mockPairCompletedEvaluated.telemetry_evaluation,
        status: 'EXPERIMENTAL_UNAUTHORIZED_STATUS',
        labelled_ground_truth_available: true,
        precision_delta: 0.0,
        recall_delta: 0.0,
        f1_delta: 0.0,
        fpr_delta: 0.0,
      },
    };
    const telEligUnknown = getTelemetryEligibility(pairUnknownStatus);
    expect(telEligUnknown.eligible).toBe(false);
    expect(telEligUnknown.displayDeltas).toBe(false);
    expect(telEligUnknown.reason).toContain('is not an authorized evaluated telemetry state');

    // Existing pair coverage: successful, failed, and unevaluated pairs
    const successfulPairElig = getTelemetryEligibility(mockPairCompletedEvaluated);
    expect(successfulPairElig.eligible).toBe(true);
    expect(successfulPairElig.displayDeltas).toBe(true);

    const failedPairElig = getTelemetryEligibility(mockPairBothFailed);
    expect(failedPairElig.eligible).toBe(false);
    expect(failedPairElig.displayDeltas).toBe(false);

    const unevaluatedPairElig = getTelemetryEligibility(mockPairContextDivergentUnevaluated);
    expect(unevaluatedPairElig.eligible).toBe(false);
    expect(unevaluatedPairElig.displayDeltas).toBe(false);
    expect(unevaluatedPairElig.reason).toContain('Detection effectiveness not evaluated');
  });

  // -------------------------------------------------------------------------
  // 8. VALID UPSTREAM EVIDENCE VISIBILITY ON DOWNSTREAM FAILURE
  // -------------------------------------------------------------------------
  it('8. Upstream Evidence Preservation: Valid upstream evidence remains eligible and visible when downstream stages fail', () => {
    // In BOTH_ARMS_FAILED pair (failed at Stage 9 validation)
    const failedPair = mockPairBothFailed;

    // Upstream Tier 2 context diff remains eligible and records shared EIDs
    const ctxElig = getContextDiffEligibility(failedPair);
    expect(ctxElig.eligible).toBe(true);
    expect(ctxElig.sharedCount).toBe(1);

    // Upstream Tier 3 spec verification remains eligible and records NEEDS_REVISION
    const specElig = getSpecDiffEligibility(failedPair);
    expect(specElig.eligible).toBe(true);
    expect(specElig.flatStatus).toBe('NEEDS_REVISION');
    expect(specElig.kgStatus).toBe('NEEDS_REVISION');

    // Downstream Tier 4 AST and Tier 5 Telemetry fail closed
    const astElig = getSigmaAstEligibility(failedPair);
    expect(astElig.eligible).toBe(false);
    expect(astElig.reason).toContain('both arms failed execution');

    const telElig = getTelemetryEligibility(failedPair);
    expect(telElig.eligible).toBe(false);
    expect(telElig.displayDeltas).toBe(false);
  });

  // -------------------------------------------------------------------------
  // 9. SCIENTIFIC CLAIM AND VERDICT CONSISTENCY
  // -------------------------------------------------------------------------
  it('9. Scientific Claim Integrity: canClaimPositiveUplift unconditionally returns false and verdicts enum is complete', () => {
    expect(canClaimPositiveUplift(mockPairCompletedEvaluated)).toBe(false);
    expect(canClaimPositiveUplift(mockPairContextDivergentUnevaluated)).toBe(false);
    expect(canClaimPositiveUplift(mockPairBothFailed)).toBe(false);
    expect(canClaimPositiveUplift(null)).toBe(false);

    // Canonical verdicts completeness
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('SAME_CONTEXT_SAME_RULE');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('DIFFERENT_CONTEXT_SAME_RULE');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('ONE_ARM_FAILED');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('BOTH_ARMS_FAILED');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('NOT_EVALUATED');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('INSUFFICIENT_EVIDENCE');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('NO_OBSERVED_DIFFERENCE');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('MEASURABLE_REGRESSION');
    expect(CANONICAL_SCIENTIFIC_VERDICTS).toContain('MIXED_BY_METRIC');
  });

  // -------------------------------------------------------------------------
  // 10. DOM CHANGES WHEN SWITCHING PAIRS
  // -------------------------------------------------------------------------
  it('10. Dynamic DOM Reactivity: Switching between evaluated, unevaluated, and failed pairs updates DOM state reactively', async () => {
    const store = useResearchStore();
    store.suiteResults = mockSuiteResults;
    store.selectedPairId = 'PAIR-TICKET-LLM-001';

    const wrapper = mount(NoKgVsKgComparison, {
      global: { plugins: [pinia, router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    // 1. Evaluated pair: displays deltas and identical logic
    expect(wrapper.find('[data-testid="telemetry-pr-delta"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="detection-logic-altered-val"]').text()).toBe('NO (Identical Logic)');

    // 2. Switch to context-divergent unevaluated pair
    await wrapper.find('[data-testid="pair-pill-TICKET-LIVE-E2E-002"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="telemetry-pr-delta"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="telemetry-deltas-suppressed"]').text()).toContain(
      'Detection effectiveness not evaluated on labelled events'
    );
    expect(wrapper.find('[data-testid="kg-only-context-count"]').text()).toBe('2 items');

    // 3. Switch to both arms failed pair
    await wrapper.find('[data-testid="pair-pill-TICKET-ST2-002"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="detection-logic-altered-val"]').text()).toBe('UNAVAILABLE (Both Arms Failed)');
    expect(wrapper.find('[data-testid="sigma-logic-unavailable-alert"]').text()).toContain(
      'Rule comparison unavailable: both arms failed execution'
    );
  });

  // -------------------------------------------------------------------------
  // 11. AUTOMATED PROHIBITED SCIENTIFIC CLAIM REGEX SCAN
  // -------------------------------------------------------------------------
  it('11. Prohibited Copy Guard: Scans mounted component DOM and confirms zero unsupported claims', async () => {
    const store = useResearchStore();
    store.suiteResults = mockSuiteResults;

    const wrapper = mount(NoKgVsKgComparison, {
      global: { plugins: [pinia, router], stubs: { RouterLink: true } },
    });
    await flushPromises();

    const fullDomText = wrapper.text();
    const violations = scanProhibitedCopy(fullDomText);

    expect(violations).toEqual([]);
    expect(fullDomText).not.toMatch(/statistically significant/i);
    expect(fullDomText).not.toMatch(/kg\s*(?:is\s*)?superior/i);
    expect(fullDomText).not.toMatch(/proven detection uplift/i);
    expect(fullDomText).not.toMatch(/universal superiority/i);
  });
});
