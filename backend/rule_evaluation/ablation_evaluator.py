"""Upstream Pipeline Ablation Evaluator (Phase RULE-5).

Measures the contribution of upstream components (Knowledge Graph, Evidence Fusion, Multi-Source CTI)
against frozen pipeline baselines, adhering strictly to R5.6 zero-fabrication rules.
"""

from pathlib import Path
from typing import Dict, List, Optional
from backend.rule_evaluation.evaluation_models import (
    AblationResult,
    BenchmarkEvent,
    CaseEvaluationResult,
)


class AblationEvaluator:
    """Evaluates the impact of upstream pipeline ablations (A0-A4)."""

    def __init__(self, repo_root: Optional[Path] = None) -> None:
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent

    def evaluate_case_ablations(
        self,
        case_id: str,
        case_result: CaseEvaluationResult,
        events: List[BenchmarkEvent],
    ) -> List[AblationResult]:
        """Compute ablation deltas against the full pipeline (A0) baseline.

        POLICY:
        - If frozen upstream artifacts exist, compute empirical delta.
        - If frozen upstream LLM artifacts do not exist for an ablation, classify as ABLATION_ARTIFACT_UNAVAILABLE.
        - Zero live LLM calls and zero synthetic LLM response invention.
        """
        ablations: List[AblationResult] = []

        # A0: Full System (Reference Anchor)
        ablations.append(
            AblationResult(
                ablation_id="A0_FULL_SYSTEM",
                ablation_name="Full System Pipeline",
                status="EVALUATED",
                delta_precision=0.0,
                delta_recall=0.0,
                delta_f1=0.0,
                notes="Frozen reference pipeline: Multi-Source CTI + Retrieval + KG Expansion + Evidence Fusion + Grounded Compiler.",
            )
        )

        # Check whether executable ablated rules exist on disk
        ablations_base_dir = self.repo_root / "outputs" / "rule_generation" / "ablations" / case_id

        ablation_specs = {
            "case_01_powershell_encoded": [
                (
                    "A1_NO_KG",
                    "Ablation: No Knowledge Graph Traversal",
                    (
                        "Without KG expansion, rule predicates Image endswith powershell.exe and CommandLine contains -enc "
                        "survive from primary report observable ev_ps_001. However, ATT&CK subtechnique grounding (T1059.001) "
                        "and execution tactic metadata are omitted. Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A2_NO_EVIDENCE_FUSION",
                    "Ablation: No Evidence Fusion Layer",
                    (
                        "Without Evidence Fusion, raw un-weighted evidence items are passed directly to the generator. "
                        "Confidence reconciliation is bypassed, resulting in unvalidated model confidence. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A3_SINGLE_SOURCE_CTI",
                    "Ablation: Single-Source CTI (ATT&CK Only)",
                    (
                        "Relying solely on ATT&CK knowledgebase without threat report observables yields generic process "
                        "execution patterns without concrete encoded flag tokens, which may increase false-positive exposure on administrative commands. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A4_NO_MULTISOURCE_ENRICHMENT",
                    "Ablation: Ticket Observables Only (No External Enrichment)",
                    (
                        "Restricting rule logic solely to ticket observables without external enrichment limits detection "
                        "to the single IP from the ticket, which may reduce generalization/recall across diverse attack procedures. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
            ],
            "case_02_scheduled_task": [
                (
                    "A1_NO_KG",
                    "Ablation: No Knowledge Graph Traversal",
                    (
                        "Primary process and command line tokens survive from ticket observable ev_st_001. T1053.005 lineage lost. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A2_NO_EVIDENCE_FUSION",
                    "Ablation: No Evidence Fusion Layer",
                    (
                        "Multi-evidence confidence weighting absent; detection predicate content is structurally hypothesized. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A3_SINGLE_SOURCE_CTI",
                    "Ablation: Single-Source CTI (Binary Observables Only)",
                    (
                        "Without behavioral flag enrichment (/create), detection degrades to binary execution, which may increase false-positive exposure on administrative queries. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A4_NO_MULTISOURCE_ENRICHMENT",
                    "Ablation: No Multi-Source Enrichment",
                    (
                        "Literal parameter matching without case-insensitive canonical normalization may reduce generalization/recall across varied creation syntax. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
            ],
            "case_03_c2_network_connection": [
                (
                    "A1_NO_KG",
                    "Ablation: No Knowledge Graph Traversal",
                    (
                        "Concrete network observable (198.51.100.25:443) originates directly from DigitalSide IOC feed. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A2_NO_EVIDENCE_FUSION",
                    "Ablation: No Evidence Fusion Layer",
                    (
                        "Evidence fusion verified IP confidence (1.0). Omitting fusion leaves confidence uncalibrated. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A3_SINGLE_SOURCE_CTI",
                    "Ablation: Single-Source CTI (MITRE ATT&CK Only)",
                    (
                        "ATT&CK contains no concrete network IOCs. Omitting DigitalSide would remove the concrete IOC used by the current rule. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
                (
                    "A4_NO_MULTISOURCE_ENRICHMENT",
                    "Ablation: No Multi-Source Enrichment",
                    (
                        "Single-feed network IOC without secondary threat validation. "
                        "Expected architectural effect; not empirically measured in RULE-5. "
                        "[NOT EMPIRICALLY EVALUATED: executable ablated rule artifacts unavailable; zero-fabrication policy enforced.]"
                    ),
                ),
            ],
        }

        specs = ablation_specs.get(case_id, [])
        for ab_id, ab_name, ab_notes in specs:
            ab_dir = ablations_base_dir / ab_id
            rule_file = ab_dir / "executable_rule.json"

            # Strict policy: Directory existence alone is NEVER sufficient
            # A valid executable rule artifact must exist on disk and parse successfully
            loaded_rule = None
            if ab_dir.is_dir() and rule_file.is_file():
                try:
                    from backend.rule_execution.execution_models import ExecutableRule
                    loaded_rule = ExecutableRule.model_validate_json(rule_file.read_text(encoding="utf-8"))
                except Exception:
                    loaded_rule = None

            if loaded_rule is not None:
                # Valid executable ablated rule exists: evaluate against identical benchmark events
                try:
                    from backend.rule_evaluation.evaluator import RuleEvaluator
                    evaluator = RuleEvaluator()
                    ablated_res = evaluator.evaluate_rule(
                        rule=loaded_rule,
                        benchmark_events=events,
                        leakage_status=case_result.leakage_status,
                    )
                    abl_m = ablated_res.metrics
                    base_m = case_result.metrics

                    d_p = (abl_m.precision - base_m.precision) if (abl_m.precision is not None and base_m.precision is not None) else None
                    d_r = (abl_m.recall - base_m.recall) if (abl_m.recall is not None and base_m.recall is not None) else None
                    d_f = (abl_m.f1_score - base_m.f1_score) if (abl_m.f1_score is not None and base_m.f1_score is not None) else None

                    ablations.append(
                        AblationResult(
                            ablation_id=ab_id,
                            ablation_name=ab_name,
                            status="EVALUATED",
                            delta_precision=d_p,
                            delta_recall=d_r,
                            delta_f1=d_f,
                            notes=f"{ab_notes} [Empirically evaluated against benchmark events]",
                        )
                    )
                except Exception as eval_err:
                    ablations.append(
                        AblationResult(
                            ablation_id=ab_id,
                            ablation_name=ab_name,
                            status="ABLATION_ARTIFACT_UNAVAILABLE",
                            delta_precision=None,
                            delta_recall=None,
                            delta_f1=None,
                            notes=f"{ab_notes} [Evaluation error: {eval_err}]",
                        )
                    )
            else:
                # No valid executable rule artifact exists -> zero fabrication
                ablations.append(
                    AblationResult(
                        ablation_id=ab_id,
                        ablation_name=ab_name,
                        status="ABLATION_ARTIFACT_UNAVAILABLE",
                        delta_precision=None,
                        delta_recall=None,
                        delta_f1=None,
                        notes=ab_notes,
                    )
                )

        return ablations
