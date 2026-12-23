"""Comparative Baseline Evaluation (Phase RULE-5).

Implements Baseline A (Minimal IOC / Direct Indicator), Baseline B (Ungrounded Ticket Observables),
and Baseline C (SigmaHQ Reference Rules) for rigorous comparative performance measurement.
"""

from typing import Dict, List, Optional
from backend.rule_evaluation.evaluation_models import (
    BaselineResult,
    BenchmarkEvent,
    ConfusionMatrix,
    DetectionMetrics,
    EvaluationPrediction,
    GroundTruthLabel,
)
from backend.rule_evaluation.metrics import (
    compute_confusion_matrix,
    compute_detection_metrics,
)


class BaselineEvaluator:
    """Evaluates comparative detection baselines against the controlled benchmark."""

    def evaluate_case_baselines(
        self,
        case_id: str,
        events: List[BenchmarkEvent],
    ) -> List[BaselineResult]:
        """Evaluate Baselines A, B, and C for a given representative case."""
        if case_id == "case_01_powershell_encoded":
            return self._evaluate_case_01(events)
        elif case_id == "case_02_scheduled_task":
            return self._evaluate_case_02(events)
        elif case_id == "case_03_c2_network_connection":
            return self._evaluate_case_03(events)
        return []

    def _evaluate_case_01(self, events: List[BenchmarkEvent]) -> List[BaselineResult]:
        ps_events = [
            e for e in events
            if ("case_01_powershell_encoded" in e.target_case_ids or not e.target_case_ids)
            and ("CommandLine" in e.normalized_fields or "Image" in e.normalized_fields)
        ]

        # -------------------------------------------------------------
        # Baseline A: Minimal IOC / Direct Indicator (Unscoped "-enc")
        # -------------------------------------------------------------
        preds_a = []
        for ev in ps_events:
            cmd = (ev.normalized_fields.get("CommandLine") or "").lower()
            matched = "-enc" in cmd
            preds_a.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["direct_ioc_enc"] if matched else [],
                )
            )
        cm_a = compute_confusion_matrix(preds_a)
        m_a = compute_detection_metrics(cm_a)
        res_a = BaselineResult(
            baseline_id="BASELINE_A_MINIMAL_IOC",
            baseline_name="Minimal IOC / Unscoped Keyword Match",
            description="Searches for literal '-enc' flag anywhere in command line without process image scoping.",
            status="EVALUATED",
            metrics=m_a,
            confusion_matrix=cm_a,
            comparison_notes="Matches encoded PowerShell but vulnerable to false positives on non-PowerShell tools containing '-enc'.",
        )

        # -------------------------------------------------------------
        # Baseline B: Ungrounded Ticket Observable Heuristic
        # -------------------------------------------------------------
        # Derived strictly from ticket observables without KG expansion or Evidence Fusion
        preds_b = []
        for ev in ps_events:
            img = (ev.normalized_fields.get("Image") or "").lower()
            cmd = (ev.normalized_fields.get("CommandLine") or "").lower()
            # Requires exact powershell.exe + the specific IP from ticket (198.51.100.25)
            matched = img.endswith("powershell.exe") and "198.51.100.25" in cmd
            preds_b.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["ticket_ip_match"] if matched else [],
                )
            )
        cm_b = compute_confusion_matrix(preds_b)
        m_b = compute_detection_metrics(cm_b)
        res_b = BaselineResult(
            baseline_id="BASELINE_B_UNGROUNDED_TICKET",
            baseline_name="Ungrounded Ticket Observable Rule",
            description="Rule restricted to literal ticket observables (powershell.exe + specific IP 198.51.100.25) without behavioral generalization.",
            status="EVALUATED",
            metrics=m_b,
            confusion_matrix=cm_b,
            comparison_notes="High precision on exact IOC replay, but severely degrades Recall (misses encoded PowerShell without the exact IP).",
        )

        # -------------------------------------------------------------
        # Baseline C: SigmaHQ Inspired Reference Heuristic
        # -------------------------------------------------------------
        # Locally reconstructed heuristic approximating SigmaHQ proc_creation_win_powershell_encoded_cmd.yml (ID: 3b6ab547-8ec2-4991-bc76-ee6615ae70bc)
        preds_c = []
        for ev in ps_events:
            img = (ev.normalized_fields.get("Image") or "").lower()
            cmd = (ev.normalized_fields.get("CommandLine") or "").lower()
            is_ps = img.endswith("powershell.exe")
            has_enc = any(f in cmd for f in (" -enc ", " -encodedcommand ", " -e "))
            matched = is_ps and has_enc
            preds_c.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["sigmahq_encoded_ps"] if matched else [],
                )
            )
        cm_c = compute_confusion_matrix(preds_c)
        m_c = compute_detection_metrics(cm_c)
        res_c = BaselineResult(
            baseline_id="BASELINE_C_SIGMAHQ",
            baseline_name="SigmaHQ Reference Heuristic (3b6ab547)",
            description="Locally reconstructed heuristic approximating SigmaHQ community rule proc_creation_win_powershell_encoded_cmd.yml (ID: 3b6ab547-8ec2-4991-bc76-ee6615ae70bc).",
            status="SIGMAHQ_INSPIRED_REFERENCE_HEURISTIC",
            metrics=m_c,
            confusion_matrix=cm_c,
            comparison_notes="Community benchmark heuristic shows high precision and recall on canonical command-line invocations.",
        )

        return [res_a, res_b, res_c]

    def _evaluate_case_02(self, events: List[BenchmarkEvent]) -> List[BaselineResult]:
        st_events = [
            e for e in events
            if ("case_02_scheduled_task" in e.target_case_ids or not e.target_case_ids)
            and ("CommandLine" in e.normalized_fields or "Image" in e.normalized_fields)
        ]

        # -------------------------------------------------------------
        # Baseline A: Minimal IOC / Binary Name Match (schtasks.exe alone)
        # -------------------------------------------------------------
        preds_a = []
        for ev in st_events:
            img = (ev.normalized_fields.get("Image") or "").lower()
            matched = img.endswith("schtasks.exe")
            preds_a.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["direct_schtasks_img"] if matched else [],
                )
            )
        cm_a = compute_confusion_matrix(preds_a)
        m_a = compute_detection_metrics(cm_a)
        res_a = BaselineResult(
            baseline_id="BASELINE_A_MINIMAL_IOC",
            baseline_name="Minimal Binary Indicator (schtasks.exe)",
            description="Matches execution of schtasks.exe binary without command line flag filtering.",
            status="EVALUATED",
            metrics=m_a,
            confusion_matrix=cm_a,
            comparison_notes="Suffers severe false positive rate (FPR 1.0 on benchmark schtasks operations) due to lack of behavioral verb filtering.",
        )

        # -------------------------------------------------------------
        # Baseline B: Ungrounded Ticket Observable Heuristic
        # -------------------------------------------------------------
        preds_b = []
        for ev in st_events:
            cmd = ev.normalized_fields.get("CommandLine") or ""
            # Literal exact case match without normalization
            matched = "schtasks.exe /create" in cmd
            preds_b.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["raw_ticket_schtasks"] if matched else [],
                )
            )
        cm_b = compute_confusion_matrix(preds_b)
        m_b = compute_detection_metrics(cm_b)
        res_b = BaselineResult(
            baseline_id="BASELINE_B_UNGROUNDED_TICKET",
            baseline_name="Ungrounded Ticket Observable Rule",
            description="Literal case-sensitive match on 'schtasks.exe /create' without parameter tokenization.",
            status="EVALUATED",
            metrics=m_b,
            confusion_matrix=cm_b,
            comparison_notes="Fails to detect variations using mixed case (e.g. /Create) or alternate binary paths.",
        )

        # -------------------------------------------------------------
        # Baseline C: SigmaHQ Inspired Reference Heuristic
        # -------------------------------------------------------------
        # Locally reconstructed heuristic approximating SigmaHQ proc_creation_win_schtasks_creation.yml (ID: 926192f4-ae57-4b0c-9f89-8b29e0618063)
        preds_c = []
        for ev in st_events:
            img = (ev.normalized_fields.get("Image") or "").lower()
            cmd = (ev.normalized_fields.get("CommandLine") or "").lower()
            is_st = img.endswith("schtasks.exe")
            has_create = " /create" in cmd or " -create" in cmd
            matched = is_st and has_create
            preds_c.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["sigmahq_schtasks_create"] if matched else [],
                )
            )
        cm_c = compute_confusion_matrix(preds_c)
        m_c = compute_detection_metrics(cm_c)
        res_c = BaselineResult(
            baseline_id="BASELINE_C_SIGMAHQ",
            baseline_name="SigmaHQ Reference Heuristic (926192f4)",
            description="Locally reconstructed heuristic approximating SigmaHQ community rule proc_creation_win_schtasks_creation.yml (ID: 926192f4-ae57-4b0c-9f89-8b29e0618063).",
            status="SIGMAHQ_INSPIRED_REFERENCE_HEURISTIC",
            metrics=m_c,
            confusion_matrix=cm_c,
            comparison_notes="Community rule heuristic achieves perfect recall on creation events, but triggers on administrative tasks (Office CTR) requiring operational tuning.",
        )

        return [res_a, res_b, res_c]

    def _evaluate_case_03(self, events: List[BenchmarkEvent]) -> List[BaselineResult]:
        net_events = [
            e for e in events
            if ("case_03_c2_network_connection" in e.target_case_ids or not e.target_case_ids)
            and ("DestinationIp" in e.normalized_fields or "DestinationPort" in e.normalized_fields)
        ]

        # -------------------------------------------------------------
        # Baseline A: Minimal IOC / Direct Destination IP
        # -------------------------------------------------------------
        preds_a = []
        for ev in net_events:
            dst_ip = ev.normalized_fields.get("DestinationIp")
            matched = dst_ip == "198.51.100.25"
            preds_a.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["direct_dst_ip"] if matched else [],
                )
            )
        cm_a = compute_confusion_matrix(preds_a)
        m_a = compute_detection_metrics(cm_a)
        res_a = BaselineResult(
            baseline_id="BASELINE_A_MINIMAL_IOC",
            baseline_name="Direct C2 IP Match",
            description="Matches destination IP 198.51.100.25 without port filtering.",
            status="EVALUATED",
            metrics=m_a,
            confusion_matrix=cm_a,
            comparison_notes="Direct IP matching detects all connections to the C2 address across all ports.",
        )

        # -------------------------------------------------------------
        # Baseline B: Ungrounded Ticket Observable (IP + Port)
        # -------------------------------------------------------------
        preds_b = []
        for ev in net_events:
            dst_ip = ev.normalized_fields.get("DestinationIp")
            dst_port = ev.normalized_fields.get("DestinationPort")
            matched = (dst_ip == "198.51.100.25") and (dst_port == 443)
            preds_b.append(
                EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=matched,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=["ticket_ip_port"] if matched else [],
                )
            )
        cm_b = compute_confusion_matrix(preds_b)
        m_b = compute_detection_metrics(cm_b)
        res_b = BaselineResult(
            baseline_id="BASELINE_B_UNGROUNDED_TICKET",
            baseline_name="Ticket Endpoint Match (IP:Port)",
            description="Matches destination IP 198.51.100.25 and port 443.",
            status="EVALUATED",
            metrics=m_b,
            confusion_matrix=cm_b,
            comparison_notes="Matches the full pipeline rule exactly for this concrete indicator case.",
        )

        # -------------------------------------------------------------
        # Baseline C: SigmaHQ Inspired Reference Heuristic
        # -------------------------------------------------------------
        res_c = BaselineResult(
            baseline_id="BASELINE_C_SIGMAHQ",
            baseline_name="SigmaHQ Reference Heuristic",
            description="Static SigmaHQ rule for specific ephemeral adversary C2 IP; community SigmaHQ does not maintain static rules for ephemeral adversary IPs.",
            status="REFERENCE_RULE_NOT_AVAILABLE",
            metrics=None,
            confusion_matrix=None,
            comparison_notes="SigmaHQ does not maintain static rules for transient adversary IP addresses; dynamic threat feed integration is standard.",
        )

        return [res_a, res_b, res_c]

