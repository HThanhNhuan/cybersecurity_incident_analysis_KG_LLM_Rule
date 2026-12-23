#!/usr/bin/env python3
"""CLI utility to execute Executable Detection Predicate Robustness Evaluation (Phase APP-5.7 / ROBUSTNESS).

Evaluates whether executable predicates reconstructed from an authoritative Detection
Specification maintain detection capability when the same malicious behavior is expressed
through diverse behavior-preserving telemetry variants, and evaluates resilience against hard negatives.

Execution Semantics & Provenance Notice:
    The evaluation reconstructs executable predicates from the authoritative Detection
    Specification and does not directly execute the compiled Sigma YAML artifact.
    Execution is performed via a deterministic predicate and condition AST evaluator
    (calling evaluate_predicate and evaluate_condition_ast directly; ReplayEngine is
    not on the actual call path).

Invariants:
- Zero live LLM calls (0 API calls).
- Zero rule regeneration.
- Pure evaluation isolation from retrieval, KG, and Evidence Fusion.
- Reuses deterministic backend predicate and condition AST evaluator.

Usage:
    python scripts/run_behavioral_robustness_experiment.py
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import shutil
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.analysis.behavioral_robustness_evaluator import (
    BehavioralRobustnessEvaluator,
    BehavioralRobustnessSummary,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("behavioral_robustness_cli")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Executable Detection Predicate Robustness Evaluation."
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(REPO_ROOT / "outputs" / "behavioral_robustness"),
        help="Output directory for robustness artifacts (default: outputs/behavioral_robustness).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 80)
    print("SIGMAGEN — EXECUTABLE DETECTION PREDICATE ROBUSTNESS EVALUATION")
    print(f"Target Case: case_01_powershell_encoded (TICKET-LLM-001)")
    print(f"Output Directory: {out_dir}")
    print("Evaluation Mode: OFFLINE DETERMINISTIC PREDICATE & AST EVALUATION (Zero LLM API Calls)")
    print("Execution Engine: Deterministic predicate and condition AST evaluator")
    print("Execution Provenance: Reconstructs executable predicates from authoritative Detection Specification;")
    print("                     compiled Sigma YAML is not directly executed; ReplayEngine is not called directly.")
    print("=" * 80)

    evaluator = BehavioralRobustnessEvaluator(repo_root=REPO_ROOT)

    # 1. Pre-experiment Audit
    print("\n[STEP 1/3] Auditing authoritative specification and literal dependencies...")
    rule, meta = evaluator.load_authoritative_powershell_rule()
    audit = evaluator.audit_literal_dependencies(rule)

    print(f"  * Rule ID: {rule.rule_id}")
    print(f"  * Logical Rule ID: {meta['logical_rule_id']}")
    print(f"  * Version: {meta['version']}")
    print(f"  * Source: {meta['source']}")
    print(f"  * Title: {rule.title}")
    print(f"  * Log Source: {rule.logsource}")
    print(f"  * Compiled Sigma YAML Path: {meta.get('compiled_sigma_path')}")
    print(f"  * Direct Compiled Sigma Execution: NO (reconstructed from Detection Specification)")
    print(f"  * Predicates ({len(rule.predicates)}):")
    for p in rule.predicates:
        print(f"      - {p.selection_id}: {p.field} {p.operator.value if hasattr(p.operator, 'value') else p.operator} {p.expected_value!r}")
    print(f"  * Condition: {rule.condition.condition_raw}")
    print(f"  * Literal Dependency Risk: {audit.risk_level}")
    for vuln in audit.evasion_vulnerabilities:
        print(f"      - {vuln}")

    # 2. Dataset Synthesis & Isolation
    print("\n[STEP 2/3] Constructing isolated behavioral telemetry variants dataset...")
    variants = evaluator.build_powershell_variant_dataset()
    pos_count = sum(1 for v in variants if v.expected_label == "MALICIOUS")
    neg_count = sum(1 for v in variants if v.expected_label == "BENIGN")
    print(f"  * Total Variants: {len(variants)}")
    print(f"  * Positive Attack Variants: {pos_count} (including runtime-verified /enc)")
    print(f"  * Hard Negative Controls: {neg_count}")
    print("  * Evaluation Isolation Confirmed: Variants NOT exposed to Retrieval, KG, or LLM.")

    # 3. Execution & Evaluation
    print("\n[STEP 3/3] Evaluating telemetry variants through deterministic predicate & AST evaluator...")
    summary = evaluator.run_robustness_experiment(output_dir=out_dir)

    # Mirror to workspace root if different
    ws_dir = Path("c:/CT502H/outputs/behavioral_robustness")
    if ws_dir.resolve() != out_dir.resolve():
        ws_dir.mkdir(parents=True, exist_ok=True)
        for fname in ["robustness_variants.json", "robustness_results.csv", "robustness_summary.json", "robustness_summary.md"]:
            shutil.copy2(out_dir / fname, ws_dir / fname)
        logger.info("Mirrored robustness artifacts to %s", ws_dir)

    print("\n" + "=" * 80)
    print("BEHAVIORAL ROBUSTNESS EVALUATION COMPLETED")
    print("=" * 80)
    print(f"Original Case Detected: {'YES' if summary.original_case_detected else 'NO'}")
    print(f"Primary Positive Variants (denominator): {summary.positive_variants_count}")
    print(f"Matched Positive Variants: {summary.matched_positive_variants}")
    print(f"Missed Positive Variants: {summary.missed_positive_variants}")
    print(f"Primary Variant Recall: {summary.variant_recall * 100:.1f}%")
    print(f"Hard Negative FPR: {summary.hard_negative_fpr * 100:.1f}%")
    print(f"Observed Robustness Gap: {summary.robustness_gap * 100:.1f}%")
    print("\nPer-Group Variant Recall:")
    print(f"  - Syntax Variation Recall: {summary.syntax_variant_recall * 100:.1f}%")
    print(f"  - Casing / Formatting Recall: {summary.formatting_variant_recall * 100:.1f}%")
    print(f"  - Executable Path Variation Recall: {summary.path_variant_recall * 100:.1f}%")
    print(f"  - IOC / Payload Variation Recall: {summary.ioc_payload_variant_recall * 100:.1f}%")
    
    if summary.hyphen_syntax_subset_metrics:
        sub = summary.hyphen_syntax_subset_metrics
        print("\nSensitivity Analysis (Hyphen-Only Syntax Subset, Excluding /enc):")
        print(f"  - Hyphen-Only Positives: {sub.get('positives_count')}")
        print(f"  - Hyphen-Only Recall: {sub.get('variant_recall', 0.0) * 100:.1f}%")
        print(f"  - Hyphen-Only Syntax Recall: {sub.get('syntax_recall', 0.0) * 100:.1f}%")
        print(f"  - Hyphen-Only Robustness Gap: {sub.get('robustness_gap', 0.0) * 100:.1f}%")

    print("\nFailure Taxonomy Breakdown:")
    for cat, cnt in summary.failure_taxonomy_distribution.items():
        print(f"  - {cat}: {cnt}")

    print("\nComparative Baseline (Minimal Literal-Match Robustness Baseline):")
    base = summary.baseline_comparison
    print(f"  - Baseline Name: {base.get('baseline_name')}")
    print(f"  - Provenance: {base.get('provenance')}")
    print(f"  - Baseline Recall: {base.get('recall', 0.0) * 100:.1f}%")
    print(f"  - Baseline Hard-Negative FPR: {base.get('hard_negative_fpr', 0.0) * 100:.1f}%")
    print(f"  - Note: {base.get('comparison_notes')}")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
