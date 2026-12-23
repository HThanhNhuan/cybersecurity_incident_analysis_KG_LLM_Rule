/**
 * frontend/src/types/frozenResearch.ts
 *
 * Strict TypeScript contract for APP-4.4D Frozen Research Evidence Snapshot.
 * Mirrors the authoritative research fixtures and experiments from:
 *   - docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json
 *   - outputs/experiments/app44d_controlled/20261118T040153919179Z/
 *   - outputs/experiments/app44d_splunk_parity_verified/20261118T054357956770Z/
 *
 * ZERO 'any' types. Read-only research data structures.
 */

export type FrozenCaseId =
  | 'case_01_powershell_encoded'
  | 'case_02_scheduled_task'
  | 'case_03_c2_network_connection';

export interface FrozenConfusionMatrix {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
}

export interface FrozenReplayMetrics {
  total_events: number;
  evaluated_events: number;
  evaluation_coverage: number;
  confusion_matrix: FrozenConfusionMatrix;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  accuracy: number;
  evaluation_scope: string;
}

export interface FrozenDetectionSpecLogsource {
  category?: string;
  product?: string;
  service?: string;
}

export interface FrozenApprovedDetectionSpec {
  specification_id: string;
  title: string;
  authoritative_case_id: string;
  target_logsource: FrozenDetectionSpecLogsource;
  primary_indicator: Record<string, string | number | boolean | Record<string, unknown>>;
  behavioral_attributes: Record<string, string | number | boolean | Record<string, unknown>>;
  correlation_requirements: Array<Record<string, unknown>>;
}

export interface FrozenSourceProvenance {
  sigma_path: string;
  sigma_sha256: string;
  spl_path: string;
  spl_sha256: string;
  spec_path: string;
  spec_sha256: string;
  metrics_path: string;
  metrics_sha256: string;
}

export interface FrozenCaseData {
  case_id: FrozenCaseId;
  title: string;
  slug: string;
  mitre_attack: string[];
  sigma_yaml: string;
  splunk_spl: string;
  detection_spec: FrozenApprovedDetectionSpec;
  replay_metrics: FrozenReplayMetrics;
  source_provenance: FrozenSourceProvenance;
}

export interface FrozenCounterexample {
  event_uid: string;
  case_id: string;
  test_category: string;
  scenario: string;
  EventID: number;
  python_status: string;
  splunk_status: string;
  parity: string;
}

export interface FrozenParityCounts {
  PARITY?: number;
  INDETERMINATE?: number;
  MISMATCH?: number;
}

export interface FrozenParitySummary {
  experiment: string;
  status: string;
  splunk_version: string;
  splunk_build: string;
  splunk_server?: string;
  splunk_index: string;
  dataset_tag: string;
  total_events: number;
  comparable_events: number;
  observed_parity: number;
  domain_constrained_comparable: number;
  domain_constrained_parity: number;
  counts: FrozenParityCounts;
  counts_by_case: Record<string, FrozenParityCounts>;
  counterexamples: FrozenCounterexample[];
  dataset_sha256: string;
  limitations: string[];
  source_provenance: {
    summary_path: string;
    summary_sha256: string;
    counterexamples_path: string;
    counterexamples_sha256: string;
  };
}

export interface FrozenControlledReplayMicroTotal {
  total_events: number;
  confusion_matrix: FrozenConfusionMatrix;
  precision: number;
  recall: number;
  f1_score: number;
  accuracy: number;
  experiment_id: string;
  source_provenance: {
    summary_path: string;
    summary_sha256: string;
  };
}

export interface FrozenResearchSnapshot {
  manifest_version: string;
  manifest_path: string;
  manifest_sha256: string;
  declared_frozen_count: number;
  experiment_runs: {
    controlled_replay_id: string;
    splunk_parity_id: string;
  };
  cases: Record<FrozenCaseId, FrozenCaseData>;
  controlled_replay_summary: FrozenControlledReplayMicroTotal;
  parity_summary: FrozenParitySummary;
  scientific_disclaimer: string;
}
