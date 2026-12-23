"""Replay Runner Orchestrator for Telemetry Replay / Execution (Phase RULE-4)."""

from datetime import datetime, timezone
import importlib.metadata
import json
from pathlib import Path
import platform
import sys
from typing import Any, Dict, List, Optional, Tuple

from backend.rule_execution.execution_models import (
    CaseFeasibilityAudit,
    CaseReplaySummary,
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    FeasibilityStatus,
    LabelReadinessReport,
    NormalizationConfig,
    NormalizationType,
    PredicateOperator,
    RawDetectionAlert,
    ReplayEvent,
    ReplayStatus,
    ReplaySuiteSummary,
    TelemetrySourceAuditRecord,
    Verdict,
)
from backend.rule_execution.field_normalization import (
    FieldNormalizer,
    get_mde_process_normalization_config,
)
from backend.rule_execution.predicate_evaluator import (
    extract_selection_identifiers,
    parse_condition,
)
from backend.rule_execution.replay_engine import ReplayEngine
from backend.rule_execution.telemetry_loader import (
    inspect_telemetry_source,
    stream_telemetry,
)


def derive_verdict(
    feasibility_audits: List[CaseFeasibilityAudit],
    case_summaries: Dict[str, CaseReplaySummary],
    label_report: LabelReadinessReport,
    upstream_compatibility_review_required: bool = False,
) -> Tuple[Verdict, List[str]]:
    """Derive primary Verdict and explicit limitations from audit, execution, and labeling evidence."""
    limitations: List[str] = []

    # 1. Collect all explicit limitations
    if upstream_compatibility_review_required:
        limitations.append(
            "UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED: Rule logic or AST exposed upstream compatibility defects."
        )

    has_execution_errors = any(
        s.execution_error_count > 0 or s.replay_status == ReplayStatus.TOOL_ERROR
        for s in case_summaries.values()
    )
    if has_execution_errors:
        limitations.append(
            "EXECUTION_LIMITATION: Execution errors were encountered during rule evaluation."
        )

    has_telemetry_missing = any(
        a.feasibility_status == FeasibilityStatus.TELEMETRY_MISSING
        for a in feasibility_audits
    )
    if has_telemetry_missing:
        limitations.append(
            "TELEMETRY_MISSING: Network connection telemetry (devicenetworkevents.jsonl) is absent from the repository."
        )

    has_mapping_unavailable = any(
        a.feasibility_status == FeasibilityStatus.FIELD_MAPPING_UNAVAILABLE
        for a in feasibility_audits
    )
    if has_mapping_unavailable:
        limitations.append(
            "FIELD_MAPPING_UNAVAILABLE: Telemetry dataset exists but required field mapping is absent."
        )

    has_thesis_norm = any(
        s.normalization_id is not None and "thesis" in s.normalization_id.lower()
        for s in case_summaries.values()
    )
    if has_thesis_norm:
        limitations.append(
            "THESIS_NORMALIZATION: Process creation rules rely on an explicit, non-official thesis normalization layer."
        )

    if label_report.rule5_label_blocker:
        limitations.append(
            "LABELS_UNAVAILABLE: Empirical telemetry lacks ground truth attack/benign labels; formal detection metrics are blocked."
        )

    # 2. Determine primary verdict based on strict hierarchy
    attempted_summaries = [
        s for s in case_summaries.values()
        if s.feasibility_status in (FeasibilityStatus.REPLAY_READY, FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING)
    ]

    if upstream_compatibility_review_required:
        verdict = Verdict.UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED
    elif attempted_summaries and all(s.replay_status == ReplayStatus.TOOL_ERROR for s in attempted_summaries):
        verdict = Verdict.FAIL
    elif has_execution_errors:
        verdict = Verdict.PASS_WITH_EXECUTION_LIMITATION
    elif has_telemetry_missing:
        verdict = Verdict.PASS_WITH_TELEMETRY_LIMITATION
    elif has_mapping_unavailable or has_thesis_norm:
        verdict = Verdict.PASS_WITH_NORMALIZATION_LIMITATION
    elif label_report.rule5_label_blocker:
        verdict = Verdict.PASS_WITH_LABEL_LIMITATION
    else:
        verdict = Verdict.PASS

    return verdict, limitations


class ReplayRunner:
    """Orchestrates telemetry feasibility audit, normalization, and deterministic detection replay."""

    def __init__(
        self,
        repo_root: Optional[Path] = None,
        max_replay_records: int = 5000,
    ) -> None:
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent
        self.max_replay_records = max_replay_records
        self.output_dir = self.repo_root / "outputs" / "rule_execution"
        self.cases_dir = self.output_dir / "cases"
        self.norm_dir = self.output_dir / "normalization"

        # Telemetry directory candidates
        self.kusto_init_dir = (
            self.repo_root
            / "datasets"
            / "inspect_evals"
            / "src"
            / "inspect_evals"
            / "cti_realm"
            / "docker"
            / "kusto_init"
            / "data"
        )
        self.hf_cache_dir = (
            self.repo_root
            / "datasets"
            / "inspect_evals"
            / "src"
            / "inspect_evals"
            / "cti_realm"
            / ".hf_cache"
            / "cti_realm"
            / "kusto_data"
        )

    def resolve_telemetry_file(self, filename: str) -> Optional[Path]:
        """Locate telemetry file across supported dataset paths."""
        for base in (self.kusto_init_dir, self.hf_cache_dir):
            target = base / filename
            if target.is_file():
                return target
        return None

    def run_environment_audit(self) -> Dict[str, Any]:
        """Record runtime environment details for scientific auditability."""
        pysigma_ver = "unknown"
        try:
            pysigma_ver = importlib.metadata.version("pySigma")
        except Exception:
            pass

        splunk_backend_ver = "unknown"
        try:
            splunk_backend_ver = importlib.metadata.version("pysigma-backend-splunk")
        except Exception:
            pass

        return {
            "python_version": sys.version,
            "platform": platform.platform(),
            "pysigma_version": pysigma_ver,
            "pysigma_backend_splunk_version": splunk_backend_ver,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }

    def run_telemetry_source_audit(self) -> List[TelemetrySourceAuditRecord]:
        """Audit all candidate telemetry datasets for records, fields, timestamps, and labels."""
        sources = [
            ("deviceprocessevents.jsonl", "ProcessCreation"),
            ("devicefileevents.jsonl", "FileEvent"),
            ("aksaudit.jsonl", "KubernetesAuditEvent"),
            ("devicenetworkevents.jsonl", "NetworkConnection"),
        ]

        records: List[TelemetrySourceAuditRecord] = []
        for fname, event_type in sources:
            fpath = self.resolve_telemetry_file(fname)
            if fpath and fpath.is_file():
                rec = inspect_telemetry_source(fpath, event_type, max_inspect=self.max_replay_records)
            else:
                rec = TelemetrySourceAuditRecord(
                    source_name=fname,
                    source_path=str(self.kusto_init_dir / fname),
                    file_exists=False,
                    file_size_bytes=0,
                    records_inspected=0,
                    event_type=event_type,
                    available_fields=[],
                    timestamp_field=None,
                    event_id_field=None,
                    labels_available=False,
                    label_field=None,
                    label_provenance=None,
                    attack_samples=0,
                    benign_samples=0,
                    unknown_samples=0,
                )
            records.append(rec)

        return records

    def run_ground_truth_label_audit(
        self, source_audits: List[TelemetrySourceAuditRecord]
    ) -> LabelReadinessReport:
        """Analyze whether empirical telemetry datasets contain ground-truth attack/benign labels."""
        total_attack = sum(s.attack_samples for s in source_audits)
        total_benign = sum(s.benign_samples for s in source_audits)
        total_unknown = sum(s.unknown_samples for s in source_audits)
        any_labels = any(s.labels_available for s in source_audits)
        has_multiclass = (total_attack > 0 and total_benign > 0)
        rule5_blocker = (not any_labels) or (not has_multiclass)

        return LabelReadinessReport(
            labels_available=any_labels,
            multiclass_labels_available=has_multiclass,
            label_field=None,
            label_values=[],
            source_provenance="CTI-REALM Microsoft Defender for Endpoint (MDE) Telemetry Cache",
            attack_samples=total_attack,
            benign_samples=total_benign,
            unknown_samples=total_unknown,
            rule5_label_blocker=rule5_blocker,
            notes=(
                "Empirical MDE telemetry lacks explicit ground-truth attack/benign annotations. "
                "All inspected records are unlabeled (UNKNOWN). Formal TP/FP/Precision/Recall evaluation "
                "in Phase RULE-5 requires a verified ground-truth reference dataset or synthetic benchmark."
            ),
        )


    def extract_executable_rule(self, case_id: str) -> ExecutableRule:
        """Extract an ExecutableRule from frozen RULE-1 detection specification and RULE-3 artifacts."""
        case_input_dir = self.repo_root / "outputs" / "rule_generation" / "examples" / case_id
        spec_path = case_input_dir / "detection_specification.json"
        if not spec_path.is_file():
            raise FileNotFoundError(f"Detection specification not found: {spec_path}")

        with open(spec_path, "r", encoding="utf-8") as f:
            spec = json.load(f)

        # Parse predicates
        predicates: List[ExecutablePredicate] = []
        for sel in spec.get("selection_conditions", []):
            op_str = sel.get("operator", "equals").lower()
            try:
                op = PredicateOperator(op_str)
            except ValueError:
                op = PredicateOperator.EQUALS

            pred = ExecutablePredicate(
                selection_id=sel["selection_id"],
                field=sel["field"],
                operator=op,
                expected_value=sel["value"],
                case_sensitive=False,
                evidence_ids=sel.get("evidence_ids", []),
                rationale=sel.get("rationale"),
            )
            predicates.append(pred)

        # Parse condition
        raw_cond = spec.get("condition", "").strip()
        ast_node = parse_condition(raw_cond)
        req_sel_ids = sorted(list(extract_selection_identifiers(ast_node)))

        cond = ExecutableCondition(
            condition_raw=raw_cond,
            ast_node=ast_node,
            required_selection_ids=req_sel_ids,
        )

        provenance_refs = {
            "rule1_manifest": f"outputs/rule_generation/examples/{case_id}/compilation_manifest.json",
            "rule2_validation": "outputs/rule_validation/summary.json",
            "rule3_translation": f"outputs/rule_backend/cases/{case_id}/splunk_translation.json",
            "detection_specification": f"outputs/rule_generation/examples/{case_id}/detection_specification.json",
        }

        # Rule ID
        rule_id = spec.get("ticket_id") or case_id
        manifest_path = case_input_dir / "compilation_manifest.json"
        if manifest_path.is_file():
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    mf = json.load(f)
                    rule_id = mf.get("rule_id", rule_id)
            except Exception:
                pass

        return ExecutableRule(
            rule_id=rule_id,
            case_id=case_id,
            title=spec.get("title", case_id),
            logsource=spec.get("log_source", {}),
            predicates=predicates,
            condition=cond,
            provenance_refs=provenance_refs,
        )

    def run_feasibility_audit(self) -> List[CaseFeasibilityAudit]:
        """Perform structured feasibility audit for all representative detection cases."""
        cases = [
            ("case_01_powershell_encoded", "process_creation", "deviceprocessevents.jsonl", ["Image", "CommandLine"]),
            ("case_02_scheduled_task", "process_creation", "deviceprocessevents.jsonl", ["Image", "CommandLine"]),
            ("case_03_c2_network_connection", "network_connection", "devicenetworkevents.jsonl", ["DestinationIp", "DestinationPort"]),
        ]

        audits: List[CaseFeasibilityAudit] = []
        for case_id, category, target_file, req_fields in cases:
            rule = self.extract_executable_rule(case_id)
            fpath = self.resolve_telemetry_file(target_file)
            exists = (fpath is not None and fpath.is_file())

            if not exists:
                audits.append(
                    CaseFeasibilityAudit(
                        case_id=case_id,
                        rule_id=rule.rule_id,
                        category=category,
                        telemetry_source_file=target_file,
                        telemetry_exists=False,
                        required_fields=req_fields,
                        fields_present_directly=False,
                        official_mapping_available=False,
                        labels_available=False,
                        feasibility_status=FeasibilityStatus.TELEMETRY_MISSING,
                        rationale=(
                            f"Required telemetry dataset '{target_file}' is absent from the repository. "
                            "Execution is blocked to prevent fabrication of synthetic network records."
                        ),
                    )
                )
            else:
                audits.append(
                    CaseFeasibilityAudit(
                        case_id=case_id,
                        rule_id=rule.rule_id,
                        category=category,
                        telemetry_source_file=target_file,
                        telemetry_exists=True,
                        required_fields=req_fields,
                        fields_present_directly=False,
                        official_mapping_available=False,
                        labels_available=False,
                        feasibility_status=FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING,
                        rationale=(
                            f"Telemetry '{target_file}' exists. Canonical fields {req_fields} are not present "
                            "directly but are mapped via documented THESIS_NORMALIZATION layer."
                        ),
                    )
                )

        return audits

    def execute_all(self) -> ReplaySuiteSummary:
        """Execute the full RULE-4 telemetry replay suite across representative cases."""
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.norm_dir.mkdir(parents=True, exist_ok=True)

        # 1. Environment audit
        env_data = self.run_environment_audit()
        with open(self.output_dir / "environment.json", "w", encoding="utf-8") as f:
            json.dump(env_data, f, indent=2)

        # 2. Telemetry source audit & ground truth audit
        source_audits = self.run_telemetry_source_audit()
        label_report = self.run_ground_truth_label_audit(source_audits)

        # 3. Feasibility audit
        feasibility_audits = self.run_feasibility_audit()
        feasibility_dict = {a.case_id: a for a in feasibility_audits}
        with open(self.output_dir / "replay_feasibility.json", "w", encoding="utf-8") as f:
            json.dump(
                {
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "telemetry_sources": [s.model_dump() for s in source_audits],
                    "case_feasibility": [a.model_dump() for a in feasibility_audits],
                },
                f,
                indent=2,
            )

        # 4. Normalization config persistence
        mde_norm_config = get_mde_process_normalization_config()
        with open(self.norm_dir / "mde_process_normalization.json", "w", encoding="utf-8") as f:
            json.dump(mde_norm_config.model_dump(), f, indent=2)

        normalizer = FieldNormalizer(mde_norm_config)
        engine = ReplayEngine(normalizer=normalizer)

        # 5. Case execution
        case_summaries: Dict[str, CaseReplaySummary] = {}
        total_records_seen = 0
        total_records_executable = 0
        total_records_skipped = 0
        total_records_errored = 0
        total_matched_events = 0
        total_unmatched_events = 0
        total_errors = 0
        rules_with_match = 0
        feasible_cases_count = 0

        for case_audit in feasibility_audits:
            case_id = case_audit.case_id
            rule = self.extract_executable_rule(case_id)
            case_out_dir = self.cases_dir / case_id
            case_out_dir.mkdir(parents=True, exist_ok=True)

            # Persist executable rule
            with open(case_out_dir / "executable_rule.json", "w", encoding="utf-8") as f:
                json.dump(rule.model_dump(), f, indent=2)

            if case_audit.feasibility_status in (
                FeasibilityStatus.REPLAY_READY,
                FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING,
            ):
                feasible_cases_count += 1
                tfile = self.resolve_telemetry_file(case_audit.telemetry_source_file)
                event_stream = stream_telemetry(tfile, max_records=self.max_replay_records)
                summary, alerts = engine.execute_rule(
                    rule=rule,
                    events=event_stream,
                    feasibility_status=case_audit.feasibility_status,
                    telemetry_source_name=case_audit.telemetry_source_file,
                )
            else:
                summary, alerts = engine.execute_rule(
                    rule=rule,
                    events=[],
                    feasibility_status=case_audit.feasibility_status,
                    telemetry_source_name=case_audit.telemetry_source_file,
                )

            case_summaries[case_id] = summary
            total_records_seen += summary.records_seen
            total_records_executable += summary.records_executable
            total_records_skipped += summary.records_skipped
            total_records_errored += summary.records_errored
            total_matched_events += summary.matched_event_count
            total_unmatched_events += summary.unmatched_event_count
            total_errors += summary.execution_error_count
            if summary.matched_event_count > 0:
                rules_with_match += 1

            # Persist per-case summary
            with open(case_out_dir / "replay_summary.json", "w", encoding="utf-8") as f:
                json.dump(summary.model_dump(), f, indent=2)

            # Persist matched alerts (jsonl)
            with open(case_out_dir / "matched_events.jsonl", "w", encoding="utf-8") as f:
                for alert in alerts:
                    f.write(json.dumps(alert.model_dump()) + "\n")

            # Persist execution errors
            with open(case_out_dir / "execution_errors.json", "w", encoding="utf-8") as f:
                json.dump(summary.execution_errors, f, indent=2)

        # Calculate suite metrics
        targeted_rule_count = len(feasibility_audits)
        replayable_rule_count = sum(
            1 for a in feasibility_audits
            if a.feasibility_status in (FeasibilityStatus.REPLAY_READY, FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING)
        )
        replay_attempted_count = sum(
            1 for a in feasibility_audits
            if a.feasibility_status in (FeasibilityStatus.REPLAY_READY, FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING)
        )
        replay_execution_success_count = sum(
            1 for s in case_summaries.values()
            if s.feasibility_status in (FeasibilityStatus.REPLAY_READY, FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING)
            and s.replay_status in (ReplayStatus.PASS, ReplayStatus.NO_MATCH)
            and s.execution_error_count == 0
        )
        replayable_rate = (replayable_rule_count / targeted_rule_count) if targeted_rule_count > 0 else 0.0
        success_rate = (replay_execution_success_count / replay_attempted_count) if replay_attempted_count > 0 else 0.0

        # Dynamic Verdict derivation
        verdict, limitations = derive_verdict(feasibility_audits, case_summaries, label_report)

        suite_summary = ReplaySuiteSummary(
            suite_version="1.0.0",
            targeted_rule_count=targeted_rule_count,
            replayable_rule_count=replayable_rule_count,
            replay_attempted_count=replay_attempted_count,
            replay_execution_success_count=replay_execution_success_count,
            replayable_rule_rate=replayable_rate,
            execution_success_rate=success_rate,
            total_records_seen=total_records_seen,
            total_records_executable=total_records_executable,
            total_records_skipped=total_records_skipped,
            total_records_errored=total_records_errored,
            total_matched_events=total_matched_events,
            total_unmatched_events=total_unmatched_events,
            total_execution_errors=total_errors,
            rules_with_at_least_one_match=rules_with_match,
            verdict=verdict,
            verdict_limitations=limitations,
            label_readiness=label_report,
            case_summaries=case_summaries,
            executed_at=datetime.now(timezone.utc).isoformat(),
        )

        with open(self.output_dir / "summary.json", "w", encoding="utf-8") as f:
            json.dump(suite_summary.model_dump(), f, indent=2)

        return suite_summary


if __name__ == "__main__":
    runner = ReplayRunner()
    result = runner.execute_all()
    print(f"Replay Suite Completed. Verdict: {result.verdict.value}")
    print(f"Total records seen: {result.total_records_seen}")
    print(f"Total matches: {result.total_matched_events}")
