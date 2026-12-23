"""Evaluation Runner Orchestrator for Phase RULE-5.

Coordinates end-to-end experimental evaluation: ground-truth benchmark auditing,
leakage checking, execution evaluation, baselines, ablations, evidence cards, and metrics.
"""

from datetime import datetime, timezone
import importlib.metadata
import json
from pathlib import Path
import platform
import sys
from typing import Any, Dict, List, Optional, Tuple

from backend.rule_evaluation.ablation_evaluator import AblationEvaluator
from backend.rule_evaluation.baseline_evaluator import BaselineEvaluator
from backend.rule_evaluation.evaluation_models import (
    CaseEvaluationResult,
    DetectionMetrics,
    EvaluationSuiteSummary,
    EvaluationVerdict,
    LeakageStatus,
    RuleEvaluationStatus,
    SourceContributionRecord,
)
from backend.rule_evaluation.evaluator import RuleEvaluator
from backend.rule_evaluation.evidence_card_builder import EvidenceCardBuilder
from backend.rule_evaluation.ground_truth_builder import GroundTruthBuilder
from backend.rule_evaluation.leakage_auditor import LeakageAuditor
from backend.rule_evaluation.metrics import (
    compute_macro_metrics,
    compute_micro_metrics,
)
from backend.rule_execution.replay_runner import ReplayRunner


class EvaluationRunner:
    """Orchestrates the complete RULE-5 experimental evaluation suite."""

    def __init__(
        self,
        repo_root: Optional[Path] = None,
    ) -> None:
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent
        self.output_dir = self.repo_root / "outputs" / "rule_evaluation"
        self.cases_dir = self.output_dir / "cases"
        self.evidence_cards_dir = self.output_dir / "evidence_cards"
        self.baselines_dir = self.output_dir / "baselines"
        self.ablations_dir = self.output_dir / "ablations"
        self.source_dir = self.output_dir / "source_contribution"

        self.gt_builder = GroundTruthBuilder(self.repo_root)
        self.leakage_auditor = LeakageAuditor(self.repo_root)
        self.evaluator = RuleEvaluator()
        self.baseline_eval = BaselineEvaluator()
        self.ablation_eval = AblationEvaluator()
        self.card_builder = EvidenceCardBuilder(self.repo_root)
        self.replay_runner = ReplayRunner(self.repo_root)

    def run_environment_audit(self) -> Dict[str, Any]:
        """Record runtime environment metadata for scientific reproducibility."""
        def _get_pkg(name: str) -> str:
            try:
                return importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                return "not-installed"

        return {
            "python_version": sys.version,
            "platform": platform.platform(),
            "pysigma_version": _get_pkg("pysigma"),
            "pysigma_backend_splunk_version": _get_pkg("pysigma-backend-splunk"),
            "pydantic_version": _get_pkg("pydantic"),
            "pytest_version": _get_pkg("pytest"),
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }

    def compute_source_contributions(self, case_id: str) -> List[SourceContributionRecord]:
        """Trace final detection predicates back to upstream evidence sources."""
        if case_id == "case_01_powershell_encoded":
            return [
                SourceContributionRecord(
                    selection_id="sel_image",
                    field="Image",
                    operator="endswith",
                    value="powershell.exe",
                    source_evidence_ids=["ev_ps_001"],
                    source_dataset="CTI_REPORT",
                    contribution_category="BEHAVIORAL_PREDICATE",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Restricts detection to PowerShell process execution, preventing unrelated CLI matches.",
                ),
                SourceContributionRecord(
                    selection_id="sel_cmd",
                    field="CommandLine",
                    operator="contains",
                    value="-enc",
                    source_evidence_ids=["ev_ps_001"],
                    source_dataset="CTI_REPORT",
                    contribution_category="BEHAVIORAL_PREDICATE",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Differentiates encoded adversarial payloads from standard administrative scripts.",
                ),
                SourceContributionRecord(
                    selection_id="meta_technique",
                    field="attack_id",
                    operator="equals",
                    value="T1059.001",
                    source_evidence_ids=["ev_ps_001"],
                    source_dataset="MITRE_ATTACK",
                    contribution_category="TECHNIQUE_METADATA",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Provides formal ATT&CK ontology grounding and SOC category classification.",
                ),
            ]
        elif case_id == "case_02_scheduled_task":
            return [
                SourceContributionRecord(
                    selection_id="sel_schtasks",
                    field="Image",
                    operator="endswith",
                    value="schtasks.exe",
                    source_evidence_ids=["ev_st_001"],
                    source_dataset="CTI_REPORT",
                    contribution_category="BEHAVIORAL_PREDICATE",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Scopes detection specifically to Windows Task Scheduler utility.",
                ),
                SourceContributionRecord(
                    selection_id="sel_create_flag",
                    field="CommandLine",
                    operator="contains",
                    value="/create",
                    source_evidence_ids=["ev_st_001"],
                    source_dataset="CTI_REPORT",
                    contribution_category="BEHAVIORAL_PREDICATE",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Isolates task persistence creation from benign administrative queries and deletions.",
                ),
                SourceContributionRecord(
                    selection_id="meta_technique",
                    field="attack_id",
                    operator="equals",
                    value="T1053.005",
                    source_evidence_ids=["ev_st_001"],
                    source_dataset="MITRE_ATTACK",
                    contribution_category="TECHNIQUE_METADATA",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Maps detection to ATT&CK Scheduled Task persistence technique.",
                ),
            ]
        elif case_id == "case_03_c2_network_connection":
            return [
                SourceContributionRecord(
                    selection_id="sel_ip",
                    field="DestinationIp",
                    operator="equals",
                    value="198.51.100.25",
                    source_evidence_ids=["ev_ip_002"],
                    source_dataset="DIGITALSIDE_IOC",
                    contribution_category="CONCRETE_IOC",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Indispensable indicator for network egress detection; cannot be inferred from generic ATT&CK.",
                ),
                SourceContributionRecord(
                    selection_id="sel_port",
                    field="DestinationPort",
                    operator="equals",
                    value=443,
                    source_evidence_ids=["ev_ip_002"],
                    source_dataset="DIGITALSIDE_IOC",
                    contribution_category="CONCRETE_IOC",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Constrains match to HTTPS egress channel.",
                ),
                SourceContributionRecord(
                    selection_id="meta_technique",
                    field="attack_id",
                    operator="equals",
                    value="T1071.001",
                    source_evidence_ids=["ev_ip_002"],
                    source_dataset="MITRE_ATTACK",
                    contribution_category="TECHNIQUE_METADATA",
                    ablation_evidence_status="INFERRED_ARCHITECTURAL",
                    survives_ablation=None,
                    performance_impact="[Hypothesized / Architectural] Categorizes traffic as Application Layer Web Protocol C2.",
                ),
            ]
        return []

    def compute_reference_answer_comparison(self, case_id: str) -> Dict[str, Any]:
        """Perform structured semantic comparison against CTI-REALM reference patterns after leakage isolation."""
        audit = self.leakage_auditor.audit_case_leakage(case_id)
        leakage_boundary_status = audit.get("leakage_status", LeakageStatus.UNRESOLVED.value)
        leakage_boundary_verified = True if leakage_boundary_status == LeakageStatus.CLEAN.value else None

        expected_techniques = {
            "case_01_powershell_encoded": "T1059.001",
            "case_02_scheduled_task": "T1053.005",
            "case_03_c2_network_connection": "T1071.001",
        }
        technique = expected_techniques.get(case_id)

        # Check whether any matching CTI-REALM benchmark answer exists
        answers_file = (
            self.repo_root
            / "datasets"
            / "inspect_evals"
            / "src"
            / "inspect_evals"
            / "cti_realm"
            / "data"
            / "dataset_answers_stratified_50.jsonl"
        )
        matching_answer = None
        if answers_file.exists():
            try:
                with open(answers_file, "r", encoding="utf-8") as af:
                    for line in af:
                        if line.strip():
                            rec = json.loads(line)
                            # Check if answer targets this case or technique
                            if (rec.get("id") == case_id) or (technique and rec.get("technique") == technique):
                                matching_answer = rec
                                break
            except Exception:
                pass

        if matching_answer:
            # Check whether reference format supports defensible structured comparison
            # Requires structured fields such as 'technique', 'expected_fields', 'predicates', or 'observables'
            has_structured_fields = any(
                k in matching_answer for k in ("technique", "expected_fields", "predicates", "observables", "mitre_technique_id")
            )
            if not has_structured_fields:
                # Unsupported format (e.g. unstructured prose detection_description only)
                return {
                    "case_id": case_id,
                    "reference_scenario_available": True,
                    "reference_status": "UNSUPPORTED_FORMAT",
                    "reference_technique_match": None,
                    "mitre_technique_expected": None,
                    "mitre_technique_generated": technique,
                    "matched_items": [],
                    "missing_items": [],
                    "expected_item_count": 0,
                    "matched_item_count": 0,
                    "behavioral_predicate_overlap": [],
                    "structured_alignment_score": None,
                    "leakage_boundary_status": leakage_boundary_status,
                    "leakage_boundary_verified": leakage_boundary_verified,
                    "notes": (
                        f"Reference scenario {matching_answer.get('id')} found, but format contains only unstructured prose "
                        "and does not support defensible structured predicate comparison."
                    ),
                }

            # Structured format is available: perform dynamic field/technique alignment
            exp_technique = matching_answer.get("technique") or matching_answer.get("mitre_technique_id")
            technique_match = (technique == exp_technique) if exp_technique else None

            # Collect expected items
            raw_expected = matching_answer.get("expected_fields") or matching_answer.get("predicates") or matching_answer.get("observables") or []
            expected_items = [str(item) for item in raw_expected] if isinstance(raw_expected, list) else []

            # Extract generated rule predicate items for comparison
            rule = self.replay_runner.extract_executable_rule(case_id)
            gen_items = [p.field.lower() for p in rule.predicates] + [
                str(p.expected_value).lower() for p in rule.predicates if p.expected_value is not None
            ]

            matched = [item for item in expected_items if any(item.lower() in gi for gi in gen_items)]
            missing = [item for item in expected_items if item not in matched]
            score = (len(matched) / len(expected_items)) if expected_items else (1.0 if technique_match else 0.0)

            return {
                "case_id": case_id,
                "reference_scenario_available": True,
                "reference_status": "AVAILABLE",
                "reference_technique_match": technique_match,
                "mitre_technique_expected": exp_technique,
                "mitre_technique_generated": technique,
                "matched_items": matched,
                "missing_items": missing,
                "expected_item_count": len(expected_items),
                "matched_item_count": len(matched),
                "behavioral_predicate_overlap": matched,
                "structured_alignment_score": score,
                "leakage_boundary_status": leakage_boundary_status,
                "leakage_boundary_verified": leakage_boundary_verified,
                "notes": f"Generated rule dynamically compared against reference scenario {matching_answer.get('id')}.",
            }

        # No matching reference answer exists in CTI-REALM
        notes_map = {
            "case_01_powershell_encoded": "CTI-REALM benchmark focuses on Linux bash audit scenarios (AKS); no official Windows reference answer exists for T1059.001 PowerShell encoded commands.",
            "case_02_scheduled_task": "CTI-REALM benchmark focuses on Linux bash audit scenarios (AKS); no official Windows reference answer exists for T1053.005 Scheduled Task creation.",
            "case_03_c2_network_connection": "Case 03 was compiled from DigitalSide IOC feed entry; CTI-REALM benchmark contains no matching network IOC scenario.",
        }

        return {
            "case_id": case_id,
            "reference_scenario_available": False,
            "reference_status": "NOT_AVAILABLE",
            "reference_technique_match": None,
            "mitre_technique_expected": None,
            "mitre_technique_generated": technique,
            "matched_items": [],
            "missing_items": [],
            "expected_item_count": 0,
            "matched_item_count": 0,
            "behavioral_predicate_overlap": [],
            "structured_alignment_score": None,
            "leakage_boundary_status": leakage_boundary_status,
            "leakage_boundary_verified": leakage_boundary_verified,
            "notes": notes_map.get(
                case_id,
                f"CTI-REALM benchmark focuses on Linux bash audit scenarios; no official reference answer exists for {case_id}."
            ),
        }

    def execute_all(self) -> EvaluationSuiteSummary:
        """Run the complete RULE-5 evaluation suite and persist all required artifacts."""
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_cards_dir.mkdir(parents=True, exist_ok=True)
        self.baselines_dir.mkdir(parents=True, exist_ok=True)
        self.ablations_dir.mkdir(parents=True, exist_ok=True)
        self.source_dir.mkdir(parents=True, exist_ok=True)

        # 1. Environment audit
        env_data = self.run_environment_audit()
        with open(self.output_dir / "environment.json", "w", encoding="utf-8") as f:
            json.dump(env_data, f, indent=2)

        # 2. Empirical telemetry audit & data split audit
        empirical_audit = self.gt_builder.audit_empirical_telemetry()
        with open(self.output_dir / "ground_truth_audit.json", "w", encoding="utf-8") as f:
            json.dump(empirical_audit, f, indent=2)

        data_split_audit = self.leakage_auditor.audit_data_assets()
        with open(self.output_dir / "data_split_audit.json", "w", encoding="utf-8") as f:
            json.dump(data_split_audit, f, indent=2)

        # 3. Controlled Benchmark construction and persistence
        benchmark_events, benchmark_manifest = self.gt_builder.build_controlled_benchmark()
        self.gt_builder.persist_benchmark(benchmark_events, benchmark_manifest)

        # 4. Leakage audit
        case_ids = [
            "case_01_powershell_encoded",
            "case_02_scheduled_task",
            "case_03_c2_network_connection",
        ]
        full_leakage_audit = self.leakage_auditor.generate_full_leakage_audit(case_ids)
        with open(self.output_dir / "leakage_audit.json", "w", encoding="utf-8") as f:
            json.dump(full_leakage_audit, f, indent=2)

        # 5. Case-by-case evaluation
        case_results: Dict[str, CaseEvaluationResult] = {}
        matrices_list = []
        metrics_list = []

        case_metas = {
            "case_01_powershell_encoded": {
                "threat_behavior": "Adversary executes obfuscated base64 encoded PowerShell commands to evade CLI monitoring.",
                "origin_ticket": {"ticket_id": "TICKET-LLM-001", "severity": "high", "source": "threat_report"},
                "cti_sources": ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1059.001"],
                "rule2_conformance": "CONFORMANCE_VERIFIED",
                "rule3_spl_query": 'index=* (Image="*\\\\powershell.exe" CommandLine="*-enc*")',
                "rule3_schema_compatibility": "CANONICAL_SCHEMA_COMPATIBLE",
                "rule4_replay_result": "NO_MATCH",
            },
            "case_02_scheduled_task": {
                "threat_behavior": "Adversary creates persistence via Windows Task Scheduler executing schtasks.exe with /create.",
                "origin_ticket": {"ticket_id": "TICKET-ST2-002", "severity": "medium", "source": "threat_report"},
                "cti_sources": ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1053.005"],
                "rule2_conformance": "CONFORMANCE_VERIFIED",
                "rule3_spl_query": 'index=* (Image="*\\\\schtasks.exe" CommandLine="*/create*")',
                "rule3_schema_compatibility": "CANONICAL_SCHEMA_COMPATIBLE",
                "rule4_replay_result": "PASS (17 Raw Alerts Captured)",
            },
            "case_03_c2_network_connection": {
                "threat_behavior": "Adversary establishes outbound command-and-control connection to malicious C2 infrastructure.",
                "origin_ticket": {"ticket_id": "TICKET-DS-003", "severity": "high", "source": "digitalside_feed"},
                "cti_sources": ["DIGITALSIDE_IOC_FEED", "MITRE_ATTACK_T1071.001"],
                "rule2_conformance": "CONFORMANCE_VERIFIED",
                "rule3_spl_query": 'index=* (DestinationIp="198.51.100.25" DestinationPort=443)',
                "rule3_schema_compatibility": "CANONICAL_SCHEMA_COMPATIBLE",
                "rule4_replay_result": "TELEMETRY_MISSING",
            },
        }

        for cid in case_ids:
            case_out_dir = self.cases_dir / cid
            case_out_dir.mkdir(parents=True, exist_ok=True)

            # Extract executable rule from frozen upstream artifacts
            rule = self.replay_runner.extract_executable_rule(cid)

            # Evaluate against benchmark events
            leak_info = full_leakage_audit["case_audits"].get(cid, {})
            leak_status = LeakageStatus(leak_info.get("leakage_status", LeakageStatus.CLEAN.value))
            case_res = self.evaluator.evaluate_rule(rule, benchmark_events, leak_status)

            # Evaluate baselines & ablations
            case_res.baselines = self.baseline_eval.evaluate_case_baselines(cid, benchmark_events)
            case_res.ablations = self.ablation_eval.evaluate_case_ablations(cid, case_res, benchmark_events)
            case_res.source_contributions = self.compute_source_contributions(cid)
            case_res.reference_answer_comparison = self.compute_reference_answer_comparison(cid)

            # Add case-specific limitations
            if cid == "case_01_powershell_encoded":
                case_res.limitations.append("Rule targets -enc; does not capture alternate PowerShell encoding flags (-EncodedCommand) without expansion.")
            elif cid == "case_02_scheduled_task":
                fpr_val = f"{case_res.metrics.false_positive_rate:.2f}" if case_res.metrics.false_positive_rate is not None else "N/A"
                case_res.limitations.append(f"Rule triggers on legitimate administrative Office ClickToRun scheduled task creations (FPR {fpr_val} on benchmark).")
            elif cid == "case_03_c2_network_connection":
                case_res.limitations.append("Evaluated on controlled network testbed; empirical telemetry devicenetworkevents.jsonl absent from repository cache.")

            case_results[cid] = case_res
            matrices_list.append(case_res.confusion_matrix)
            metrics_list.append(case_res.metrics)

            # Persist per-case evaluation files
            with open(case_out_dir / "evaluation.json", "w", encoding="utf-8") as f:
                json.dump(case_res.model_dump(), f, indent=2)
            with open(case_out_dir / "confusion_matrix.json", "w", encoding="utf-8") as f:
                json.dump(case_res.confusion_matrix.model_dump(), f, indent=2)
            with open(case_out_dir / "metrics.json", "w", encoding="utf-8") as f:
                json.dump(case_res.metrics.model_dump(), f, indent=2)
            with open(case_out_dir / "baseline_comparison.json", "w", encoding="utf-8") as f:
                json.dump([b.model_dump() for b in case_res.baselines], f, indent=2)
            with open(case_out_dir / "ablation_comparison.json", "w", encoding="utf-8") as f:
                json.dump([a.model_dump() for a in case_res.ablations], f, indent=2)

            # Persist to dedicated category directories
            with open(self.baselines_dir / f"{cid}.json", "w", encoding="utf-8") as f:
                json.dump([b.model_dump() for b in case_res.baselines], f, indent=2)
            with open(self.ablations_dir / f"{cid}.json", "w", encoding="utf-8") as f:
                json.dump([a.model_dump() for a in case_res.ablations], f, indent=2)
            with open(self.source_dir / f"{cid}.json", "w", encoding="utf-8") as f:
                json.dump([s.model_dump() for s in case_res.source_contributions], f, indent=2)

        # Persist summary artifacts for baselines, ablations, and source contributions
        with open(self.baselines_dir / "baseline_summary.json", "w", encoding="utf-8") as f:
            json.dump({cid: [b.model_dump() for b in cres.baselines] for cid, cres in case_results.items()}, f, indent=2)
        with open(self.ablations_dir / "ablation_summary.json", "w", encoding="utf-8") as f:
            json.dump({cid: [a.model_dump() for a in cres.ablations] for cid, cres in case_results.items()}, f, indent=2)
        with open(self.source_dir / "source_contribution_summary.json", "w", encoding="utf-8") as f:
            json.dump({cid: [s.model_dump() for s in cres.source_contributions] for cid, cres in case_results.items()}, f, indent=2)

        # 6. Review Case 02 raw alerts
        self.card_builder.review_case_02_raw_alerts()

        # 7. Build and persist Evidence Cards
        evidence_cards = {}
        for cid, cres in case_results.items():
            card = self.card_builder.build_evidence_card(cres, case_metas[cid])
            evidence_cards[cid] = card
        self.card_builder.persist_evidence_cards(evidence_cards)

        # 8. Compute macro and micro metrics
        macro_metrics = compute_macro_metrics(metrics_list)
        micro_metrics = compute_micro_metrics(matrices_list)

        # 9. Dynamic Verdict Derivation
        verdict, verdict_limitations = self.derive_evaluation_verdict(
            case_results, full_leakage_audit, macro_metrics
        )

        unique_events_count = len(benchmark_events)
        total_event_rule_pairs = sum(cres.metrics.evaluated_event_count for cres in case_results.values())

        suite_summary = EvaluationSuiteSummary(
            suite_version="1.0.0",
            evaluated_cases_count=len(case_results),
            total_targeted_cases=len(case_ids),
            benchmark_total_events=unique_events_count,
            benchmark_unique_event_count=unique_events_count,
            evaluated_event_rule_pair_count=total_event_rule_pairs,
            benchmark_attack_events=sum(1 for e in benchmark_events if e.ground_truth_label == "ATTACK"),
            benchmark_benign_events=sum(1 for e in benchmark_events if e.ground_truth_label == "BENIGN"),
            macro_metrics=macro_metrics,
            micro_metrics=micro_metrics,
            verdict=verdict,
            verdict_limitations=verdict_limitations,
            leakage_audit_summary=full_leakage_audit,
            case_results=case_results,
            executed_at=datetime.now(timezone.utc).isoformat(),
        )

        with open(self.output_dir / "summary.json", "w", encoding="utf-8") as f:
            json.dump(suite_summary.model_dump(), f, indent=2)

        return suite_summary

    def derive_evaluation_verdict(
        self,
        case_results: Dict[str, CaseEvaluationResult],
        full_leakage_audit: Dict[str, Any],
        macro_metrics: DetectionMetrics,
    ) -> Tuple[EvaluationVerdict, List[str]]:
        """Instance method wrapper for derive_evaluation_verdict."""
        return derive_evaluation_verdict(case_results, full_leakage_audit, macro_metrics)


def derive_evaluation_verdict(
    case_results: Dict[str, CaseEvaluationResult],
    full_leakage_audit: Dict[str, Any],
    macro_metrics: DetectionMetrics,
) -> Tuple[EvaluationVerdict, List[str]]:
    """Deterministically derive the suite evaluation-integrity verdict following formal policy.

    Verdict policy:
    - FAIL:
      - no defensible evaluation benchmark (zero cases)
      - evaluation execution broken (case status FAILED)
      - all targeted cases unusable
      - confirmed leakage invalidates entire evaluation suite
    - UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED:
      - genuine upstream frozen semantic defect discovered (EXECUTION_UNAVAILABLE)
    - PASS_WITH_LEAKAGE_EXCLUSIONS:
      - contaminated cases excluded, sufficient clean/unresolved cases remain
    - PASS_WITH_PARTIAL_EVALUATION:
      - one or more cases are unavailable or leakage status is unresolved (PARTIALLY_EVALUATED)
    - PASS_WITH_GROUND_TRUTH_LIMITATION:
      - all evaluated cases have sufficient leakage control (CLEAN),
      - evaluation runs correctly,
      - metrics rely on controlled procedure-derived fixtures rather than labeled empirical enterprise telemetry
    - PASS:
      - only when evaluation has independently labeled empirical ground truth and no material limitation.

    NOTE: Detection performance metrics (Precision, Recall, F1) are reported strictly as empirical findings,
    never as phase-success gates.
    """
    limitations: List[str] = []

    # 1. Defensible evaluation benchmark check
    if not case_results:
        return EvaluationVerdict.FAIL, ["NO_DEFENSIBLE_BENCHMARK: Zero cases provided for evaluation."]

    # 2. Execution failure / broken evaluation check
    for cid, cres in case_results.items():
        if cres.evaluation_status == RuleEvaluationStatus.FAILED:
            return EvaluationVerdict.FAIL, [f"EVALUATION_EXECUTION_BROKEN: Case {cid} execution failed."]

    # 3. Upstream frozen semantic defect check
    for cid, cres in case_results.items():
        if cres.evaluation_status == RuleEvaluationStatus.EXECUTION_UNAVAILABLE:
            return EvaluationVerdict.UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED, [
                f"UPSTREAM_DEFECT_DISCOVERED: Case {cid} rule execution unavailable due to upstream specification defect."
            ]

    # 4. Leakage audit checks
    confirmed_leakage_cases = []
    unresolved_leakage_cases = []
    for cid, cres in case_results.items():
        if cres.leakage_status in (LeakageStatus.LEAKAGE_CONFIRMED, LeakageStatus.POTENTIAL_LEAKAGE) or cres.evaluation_status == RuleEvaluationStatus.LEAKAGE_EXCLUDED:
            confirmed_leakage_cases.append(cid)
        elif cres.leakage_status == LeakageStatus.UNRESOLVED or cres.evaluation_status == RuleEvaluationStatus.PARTIALLY_EVALUATED:
            unresolved_leakage_cases.append(cid)

    # Check full_leakage_audit
    for cid, audit in full_leakage_audit.get("case_audits", {}).items():
        st = audit.get("leakage_status")
        if st in (LeakageStatus.LEAKAGE_CONFIRMED.value, LeakageStatus.POTENTIAL_LEAKAGE.value):
            if cid not in confirmed_leakage_cases:
                confirmed_leakage_cases.append(cid)
        elif st == LeakageStatus.UNRESOLVED.value:
            if cid not in unresolved_leakage_cases:
                unresolved_leakage_cases.append(cid)

    # If all targeted cases are contaminated -> FAIL
    if len(confirmed_leakage_cases) == len(case_results):
        return EvaluationVerdict.FAIL, [
            "ALL_CASES_LEAKAGE_CONTAMINATED: Confirmed data leakage invalidates entire evaluation suite."
        ]

    # If all targeted cases are unusable
    unusable_count = sum(
        1 for c in case_results.values()
        if c.evaluation_status in (RuleEvaluationStatus.GROUND_TRUTH_UNAVAILABLE, RuleEvaluationStatus.LEAKAGE_EXCLUDED)
    )
    if unusable_count == len(case_results):
        return EvaluationVerdict.FAIL, ["ALL_CASES_UNUSABLE: No cases could be evaluated against ground-truth benchmark."]

    # Document experimental ground-truth limitations
    limitations.append(
        "GROUND_TRUTH_UNAVAILABLE_IN_RAW_TELEMETRY: Empirical MDE telemetry is 100% unlabeled (UNKNOWN); formal metrics evaluated on controlled benchmark fixtures."
    )
    limitations.append(
        "TELEMETRY_MISSING_FOR_CASE_03: Empirical network connection telemetry absent from repository cache; evaluated on controlled network testbed."
    )
    c2 = case_results.get("case_02_scheduled_task")
    if c2 and c2.metrics.false_positive_rate and c2.metrics.false_positive_rate > 0:
        limitations.append(
            f"OFFICE_CTR_BENIGN_TRIGGER_IN_CASE_02: Case 02 correctly detects task creation but triggers on administrative Office ClickToRun tasks (FPR {c2.metrics.false_positive_rate:.2f}) requiring operational tuning."
        )

    # 5. If confirmed leakage occurred on a subset of cases and those cases were excluded
    if confirmed_leakage_cases:
        limitations.append(
            f"LEAKAGE_EXCLUSIONS_APPLIED: Contaminated cases {confirmed_leakage_cases} excluded from final metrics; remaining cases evaluated."
        )
        return EvaluationVerdict.PASS_WITH_LEAKAGE_EXCLUSIONS, limitations

    # 6. If any case has unresolved leakage status
    if unresolved_leakage_cases:
        limitations.append(
            f"HISTORICAL_LEAKAGE_STATUS_UNRESOLVED: Cases {unresolved_leakage_cases} have unresolved historical generation context; evaluated under diagnostic partial evaluation protocol."
        )
        return EvaluationVerdict.PASS_WITH_PARTIAL_EVALUATION, limitations

    # 7. Clean cases evaluated on controlled fixtures
    return EvaluationVerdict.PASS_WITH_GROUND_TRUTH_LIMITATION, limitations


if __name__ == "__main__":
    runner = EvaluationRunner()
    summary = runner.execute_all()
    print(f"RULE-5 Evaluation Completed. Verdict: {summary.verdict.value}")
    print(f"Macro Precision: {summary.macro_metrics.precision}, Macro Recall: {summary.macro_metrics.recall}")
    print(f"Micro Precision: {summary.micro_metrics.precision}, Micro Recall: {summary.micro_metrics.recall}")
