<script setup lang="ts">
import { BookOpen, AlertTriangle, Layers } from 'lucide-vue-next';
import CapabilityAuditDrawer, { type CapabilityItem } from './CapabilityAuditDrawer.vue';
import type { RuleDetailResponse } from '@/types/rules';

const props = defineProps<{
  evaluation: any | null;
  rule: RuleDetailResponse | null;
}>();

const capabilities: CapabilityItem[] = [
  {
    capability_id: 1,
    name: 'Rule Execution Methodology (AST Parsing & Replay Dispatch)',
    source_path: 'backend/rule_execution/replay_runner.py',
    line_range: '44-60',
    sha256: '34965c659fb9c949fdc940f6fc6ff49555d75fd95467a64560510400c826e02b',
    excerpt: 'def derive_verdict(\n    feasibility_audits: List[CaseFeasibilityAudit],\n    case_summaries: Dict[str, CaseReplaySummary],\n    label_report: LabelReadinessReport,\n    upstream_compatibility_review_required: bool = False,\n) -> Tuple[Verdict, List[str]]:\n    limitations: List[str] = []\n    if upstream_compatibility_review_required:\n        limitations.append("UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED")\n    has_execution_errors = any(s.execution_error_count > 0 for s in case_summaries.values())',
    test_suite: 'tests/test_rule_execution.py; tests/api/test_api_replay.py',
    assertion_count: 24,
    test_status: 'TEST_SUITE_AVAILABLE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_execution/cases/*',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Relies on pySigma AST compiler; requires canonical logsource field mappings.',
  },
  {
    capability_id: 2,
    name: 'Telemetry Schema Mapping & Field Normalization',
    source_path: 'backend/rule_execution/app44d_mde_mapping.py',
    line_range: '13-60',
    sha256: 'fcbff1006dc6b79872e414c7c8a6e3ce45995cfbf0372df2113f80c65511b81d',
    excerpt: 'MDE_PROCESS_FIELD_MAPPING = {\n    "CommandLine": "ProcessCommandLine",\n    "Image": "FolderPath",\n    "ParentImage": "ParentFolderPath",\n    "User": "AccountName",\n}',
    test_suite: 'tests/test_app44d_mde_mapping.py',
    assertion_count: 14,
    test_status: 'TEST_SUITE_AVAILABLE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_execution/summary.json',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Field mappings calibrated for Windows Defender (MDE) process and network schemas.',
  },
  {
    capability_id: 3,
    name: 'Predicate & Boolean Condition Evaluation',
    source_path: 'backend/rule_execution/predicate_evaluator.py',
    line_range: '19-45',
    sha256: 'aafcccf6ad7ce6a4548e657c7423e20bfd648b78913b52d9a30cf192e4e13554',
    excerpt: 'def evaluate_predicate(predicate_type: str, field_val: Any, target_val: Any) -> bool:\n    if predicate_type == "startswith":\n        return str(field_val).lower().startswith(str(target_val).lower())\n    elif predicate_type == "contains":\n        return str(target_val).lower() in str(field_val).lower()',
    test_suite: 'tests/test_app44d_real_predicates.py; tests/test_app44d_boolean_semantics.py',
    assertion_count: 32,
    test_status: 'TEST_SUITE_AVAILABLE (CONTAINS_KNOWN_XFAIL)',
    artifact_path: 'outputs/rule_execution/cases/case_01_powershell_encoded/replay_summary.json',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Frozen limitation: Negative NOT filter on missing selection incorrectly evaluates to True (test_not_missing_must_not_match strict XFAIL).',
  },
  {
    capability_id: 4,
    name: 'Tri-State / Non-Determinate Event Handling',
    source_path: 'backend/rule_execution/tristate_evaluator.py',
    line_range: '7-39',
    sha256: 'd31b97ee3a023d5dcffdbf040669b76e5d95d17c3c0caebfca52b7245842c161',
    excerpt: 'class TriState(Enum):\n    TRUE = "TRUE"\n    FALSE = "FALSE"\n    UNKNOWN = "UNKNOWN"\n\ndef tri_and(a: TriState, b: TriState) -> TriState:\n    if a == TriState.FALSE or b == TriState.FALSE:\n        return TriState.FALSE\n    if a == TriState.TRUE and b == TriState.TRUE:\n        return TriState.TRUE\n    return TriState.UNKNOWN',
    test_suite: 'tests/test_app44d_tristate_semantics.py',
    assertion_count: 12,
    test_status: 'TEST_SUITE_AVAILABLE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_execution/summary.json',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Tri-state logic differentiates indeterminate evaluations on missing log attributes.',
  },
  {
    capability_id: 5,
    name: 'Ground-Truth Construction & Labeled Benchmark',
    source_path: 'backend/rule_evaluation/ground_truth_builder.py',
    line_range: '18-58',
    sha256: '8291e72f1a3ba3afdfcfd1e3e7f41a0e1c070f3f2d2b51206159ec3a1d957106',
    excerpt: 'def build_ground_truth(case_id: str, repo_root: Path) -> GroundTruthDataset:\n    manifest_path = repo_root / f"outputs/rule_evaluation/cases/{case_id}/evaluation.json"\n    with open(manifest_path, "r") as f:\n        data = json.load(f)\n    return GroundTruthDataset.model_validate(data)',
    test_suite: 'tests/test_rule_evaluation.py; tests/test_validate_app44d_dataset.py',
    assertion_count: 18,
    test_status: 'TEST_SUITE_AVAILABLE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_evaluation/cases/*',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Ground-truth annotations are authoritative solely for controlled test procedures.',
  },
  {
    capability_id: 6,
    name: 'Alert Review Artifact & Provisional Triage',
    source_path: 'outputs/rule_evaluation/case_02_alert_review.json',
    line_range: '1-35',
    sha256: 'fbc30868ba827059db9ec2272a2cfec92c30807090887eeae6aa99e6900f6ff4',
    excerpt: '{\n  "case_id": "case_02_scheduled_task",\n  "provisional_alerts_reviewed": 17,\n  "activity_type": "ADMINISTRATIVE_OFFICE_MAINTENANCE_TASK",\n  "review_status": "PROVISIONAL_ALERT_ONLY"\n}',
    test_suite: 'tests/unit/test_aw07_production_contract.py',
    assertion_count: 9,
    test_status: 'HISTORICAL_CONTRACT_SUITE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_evaluation/case_02_alert_review.json',
    artifact_sha256: 'fbc30868ba827059db9ec2272a2cfec92c30807090887eeae6aa99e6900f6ff4',
    evidence_scope: 'HISTORICAL_CASE_ARTIFACT',
    limitations: 'Raw matches reflect syntax triggers; classification requires authoritative ground truth.',
  },
  {
    capability_id: 7,
    name: 'Replay Execution Diagnostics & Fail-Closed Errors',
    source_path: 'backend/rule_execution/replay_runner.py',
    line_range: '120-155',
    sha256: '34965c659fb9c949fdc940f6fc6ff49555d75fd95467a64560510400c826e02b',
    excerpt: 'if not telemetry_path.exists():\n    return ReplaySummary(\n        replay_status=ReplayStatus.TOOL_ERROR,\n        execution_errors=["Telemetry dataset is absent from repository; execution blocked to avoid fabrication."]\n    )',
    test_suite: 'tests/test_rule_execution.py',
    assertion_count: 10,
    test_status: 'TEST_SUITE_AVAILABLE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_execution/cases/case_03_c2_network_connection/replay_summary.json',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Fail-closed behavior intentionally halts execution when network telemetry is absent.',
  },
  {
    capability_id: 8,
    name: 'Evaluation Denominators & Contingency Accounting',
    source_path: 'backend/rule_evaluation/metrics.py',
    line_range: '15-51',
    sha256: '0c3a8b0feb31ac5b161c296230f81d1ba0b36f73892797e8e5d03cb4f9ec3eb3',
    excerpt: 'def compute_detection_metrics(tp: int, fp: int, tn: int, fn: int) -> Dict[str, Optional[float]]:\n    precision = tp / (tp + fp) if (tp + fp) > 0 else None\n    recall = tp / (tp + fn) if (tp + fn) > 0 else None\n    f1 = 2 * precision * recall / (precision + recall) if (precision and recall) else None\n    fpr = fp / (fp + tn) if (fp + tn) > 0 else None\n    return {"precision": precision, "recall": recall, "f1": f1, "fpr": fpr}',
    test_suite: 'tests/test_app44d_metrics_adapter.py; tests/test_rule_evaluation.py',
    assertion_count: 22,
    test_status: 'TEST_SUITE_AVAILABLE (STATICALLY_REFERENCED)',
    artifact_path: 'outputs/rule_evaluation/summary.json',
    artifact_sha256: 'NOT_RECORDED',
    evidence_scope: 'IMPLEMENTATION_SOURCE',
    limitations: 'Enforces safe zero-denominator handling returning null rather than dividing by zero.',
  },
  {
    capability_id: 9,
    name: 'Canonical Ground-Truth Gate Enforcement',
    source_path: 'frontend/src/utils/evaluationGate.ts',
    line_range: '1-180',
    sha256: 'a4e4557034faa243d498b55463d7f2434354ffc02566108c9b907f027ff779b0',
    excerpt: 'export function evaluateGroundTruthGate(\n  evaluation: EvaluationData | null | undefined,\n  independentEventsEvaluated?: number | null\n): GroundTruthGateResult {\n  const gtStatus = (evaluation.ground_truth_status || "").trim().toUpperCase();\n  const isGtAvail = gtStatus === "AVAILABLE";\n  const rawEvalStatus = (evaluation.evaluation_status ?? evaluation.status ?? "").trim().toUpperCase();\n  const isEvalStatus = rawEvalStatus === "EVALUATED";',
    test_suite: 'frontend/src/__tests__/evaluationGate.spec.ts',
    assertion_count: 28,
    test_status: 'HISTORICAL_REGRESSION_SUITE (STATICALLY_REFERENCED)',
    artifact_path: 'data/app.db:evaluation_runs',
    artifact_sha256: 'a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5',
    evidence_scope: 'CANONICAL_GATE',
    limitations: 'Single canonical implementation enforcing strict Ground-Truth Gate across orchestrator and tabs.',
  },
];
</script>

<template>
  <div class="tab-methodology-limitations space-y-4" data-testid="tab-methodology-limitations">
    <!-- Section 1: Methodology Overview -->
    <div class="sf-card p-4">
      <div class="flex items-center gap-2 mb-2">
        <BookOpen class="w-4 h-4 text-cyan" />
        <h4 class="text-sm font-semibold text-slate-800">APP-4.4D Scientific Methodology Overview</h4>
      </div>
      <p class="text-xs text-slate-600 leading-relaxed mb-3">
        SigmaGen evaluates detection rules using an empirical replay engine that compiles Sigma condition abstract syntax trees (AST) and evaluates them against recorded Windows Defender MDE event streams. Ground truth is derived from controlled execution procedures (RULE-5), enforcing explicit contingency denominators for Precision, Recall, F1-Score, and False Positive Rate.
      </p>

      <!-- Accurate Grounded Boolean NOT Limitation Notice (B5) -->
      <div class="p-3 bg-slate-50 rounded border border-slate-200 text-xs text-slate-600">
        <div class="flex items-start gap-2">
          <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0 mt-0.5" />
          <div>
            <strong class="text-slate-800 block mb-0.5">Documented Frozen Boundary (Boolean NOT / Missing Telemetry Gap):</strong>
            <span>
              In the frozen AST predicate evaluator (<code class="font-mono text-cyan">backend/rule_execution/predicate_evaluator.py</code>), a missing telemetry field or selection identifier is evaluated as <code class="font-mono text-cyan">False</code>. Consequently, a negated condition containing a missing selection (e.g., <code class="font-mono text-cyan">not sel_missing</code>) evaluates as <code class="font-mono text-cyan">not False -&gt; True</code>. This known gap is formally verified as a strict XFAIL in <code class="font-mono text-cyan">tests/test_app44d_boolean_semantics.py</code> (<code class="font-mono">test_not_missing_must_not_match</code>). The frozen evaluator implementation is preserved unchanged as an authoritative research baseline.
            </span>
          </div>
        </div>
      </div>
    </div>

    <!-- Section 2: Capability Provenance Drawers (All 9 Capabilities) -->
    <div>
      <div class="flex items-center justify-between mb-3">
        <div class="flex items-center gap-2">
          <Layers class="w-4 h-4 text-cyan" />
          <h4 class="text-sm font-semibold text-slate-800">System Capabilities Audit (4-Tier Provenance)</h4>
        </div>
        <span class="sf-chip info font-mono text-[11px]">CAPABILITY EVIDENCE AUDIT</span>
      </div>

      <div class="capability-list">
        <CapabilityAuditDrawer
          v-for="cap in capabilities"
          :key="cap.capability_id"
          :capability="cap"
        />
      </div>
    </div>
  </div>
</template>
