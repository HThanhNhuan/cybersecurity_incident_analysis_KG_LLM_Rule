"""Generate Baseline Evidence Quality Metrics from Manual Review Annotations.

Calculates official baseline quality metrics from the 45 manually annotated samples in
outputs/manual_review_annotated.json:
1. Review Coverage (45 total, 15 per source, null label breakdown)
2. Basic Accuracy Metrics (numerator, denominator, rate, reviewed count)
3. Sample-Based Semantic Evidence Precision (TP, FP, precision)
4. Source-Level Metrics (CTI_REALM, MITRE_ATTACK, DIGITALSIDE)
5. Error Breakdown (false positive categories, semantic relevance, source, evidence type, main semantic errors)
6. Limitations (recall/f1 status = not_available)
7. Interpretation (lexical vs semantic correctness by source)

Outputs:
- outputs/evidence_quality_metrics.json
- outputs/evidence_quality_metrics.txt
- updates outputs/evidence_quality_report.json
- updates outputs/evidence_quality_report.txt
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict

from backend.analysis.evidence_quality_evaluator import EvidenceQualityEvaluator


def compute_sha256(filepath: str) -> str:
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def generate_baseline_metrics() -> Dict[str, Any]:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    outputs_dir = os.path.join(workspace_root, "outputs")
    annotated_json_path = os.path.join(outputs_dir, "manual_review_annotated.json")

    # Step 1: Pre-execution hash check
    hash_before = compute_sha256(annotated_json_path)
    print(f"[*] Pre-run SHA256 of manual_review_annotated.json: {hash_before}")

    with open(annotated_json_path, "r", encoding="utf-8") as f:
        annotated_data = json.load(f)

    samples = annotated_data.get("samples", [])
    assert len(samples) == 45, f"Expected 45 samples, got {len(samples)}"

    evaluator = EvidenceQualityEvaluator()
    eval_result = evaluator.evaluate_annotations(samples)

    # Prepare standalone metrics document
    metrics_doc = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "milestone": "EVIDENCE_EXTRACTION_QUALITY_EVALUATION",
            "evaluator": "EvidenceQualityEvaluator",
            "input_source": "outputs/manual_review_annotated.json",
            "annotation_source_hash": hash_before,
        },
        "review_coverage": eval_result["review_coverage"],
        "overall_metrics": eval_result["overall_metrics"],
        "source_metrics": eval_result["source_metrics"],
        "error_breakdown": eval_result["error_breakdown"],
        "semantic_relevance_breakdown": eval_result["semantic_relevance_breakdown"],
        "main_semantic_error_categories": eval_result["main_semantic_error_categories"],
        "limitations": eval_result["limitations"],
        "interpretation": eval_result["interpretation"],
    }

    # 1. Write outputs/evidence_quality_metrics.json
    metrics_json_path = os.path.join(outputs_dir, "evidence_quality_metrics.json")
    with open(metrics_json_path, "w", encoding="utf-8") as f:
        json.dump(metrics_doc, f, indent=2, ensure_ascii=False)
    print(f"[+] Written {metrics_json_path}")

    # 2. Write outputs/evidence_quality_metrics.txt
    metrics_txt_path = os.path.join(outputs_dir, "evidence_quality_metrics.txt")
    with open(metrics_txt_path, "w", encoding="utf-8") as f:
        f.write("=" * 80 + "\n")
        f.write("OFFICIAL BASELINE EVIDENCE QUALITY METRICS REPORT\n")
        f.write("=" * 80 + "\n\n")
        f.write(f"Generated At:    {metrics_doc['metadata']['generated_at']}\n")
        f.write(f"Milestone:       {metrics_doc['metadata']['milestone']}\n")
        f.write(f"Input Dataset:   outputs/manual_review_annotated.json\n")
        f.write(f"Dataset SHA-256: {metrics_doc['metadata']['annotation_source_hash']}\n\n")

        # 1. Coverage
        cov = metrics_doc["review_coverage"]
        f.write("1. REVIEW COVERAGE\n")
        f.write("-" * 50 + "\n")
        f.write(f"  - Total Evaluated Samples:     {cov['total_samples']}\n")
        for src, cnt in cov["reviewed_samples_by_source"].items():
            f.write(f"    * Source '{src}': {cnt} samples reviewed\n")
        f.write("  - Unreviewed / Null Label Counts:\n")
        for lbl, null_cnt in cov["unreviewed_or_null_label_counts"].items():
            f.write(f"    * {lbl:<28}: {null_cnt} null(s)\n")
        f.write(f"  - Status:                      {cov['coverage_status']}\n\n")

        # 2. Overall Accuracy Metrics
        ov = metrics_doc["overall_metrics"]
        f.write("2. BASIC ACCURACY METRICS (OVERALL N=45)\n")
        f.write("-" * 50 + "\n")
        for m_name in [
            "extraction_accuracy",
            "type_accuracy",
            "normalization_accuracy",
            "entity_reference_accuracy",
            "provenance_accuracy",
        ]:
            m = ov[m_name]
            f.write(f"  - {m_name:<28}: {m['numerator']}/{m['denominator']} = {m['value']} (reviewed={m['reviewed_count']})\n")
        f.write("\n")

        # 3. Sample-Based Semantic Evidence Precision
        sp = ov["sample_based_semantic_evidence_precision"]
        f.write("3. SAMPLE-BASED SEMANTIC EVIDENCE PRECISION\n")
        f.write("-" * 50 + "\n")
        f.write(f"  - Metric Name:                 sample_based_semantic_evidence_precision\n")
        f.write(f"  - True Positives (TP):         {sp['numerator']} (correct_extraction=true AND correct_type=true)\n")
        f.write(f"  - Total Candidates (TP + FP):  {sp['denominator']} (all valid extractions reviewed for type)\n")
        f.write(f"  - Precision Value:             {sp['numerator']}/{sp['denominator']} = {sp['value']}\n")
        f.write(f"  - Note:                        Evaluated strictly on sample set (N=45); not a corpus-wide estimate.\n\n")

        # 4. Source-Level Metrics
        f.write("4. SOURCE-LEVEL METRICS\n")
        f.write("-" * 50 + "\n")
        for src, sm in metrics_doc["source_metrics"].items():
            f.write(f"Source: [{src.upper()}] (N={sm['reviewed_samples']})\n")
            f.write(f"  - extraction_accuracy:         {sm['extraction_accuracy']['numerator']}/{sm['extraction_accuracy']['denominator']} = {sm['extraction_accuracy']['value']}\n")
            f.write(f"  - type_accuracy:               {sm['type_accuracy']['numerator']}/{sm['type_accuracy']['denominator']} = {sm['type_accuracy']['value']}\n")
            f.write(f"  - normalization_accuracy:      {sm['normalization_accuracy']['numerator']}/{sm['normalization_accuracy']['denominator']} = {sm['normalization_accuracy']['value']}\n")
            f.write(f"  - entity_reference_accuracy:   {sm['entity_reference_accuracy']['numerator']}/{sm['entity_reference_accuracy']['denominator']} = {sm['entity_reference_accuracy']['value']}\n")
            f.write(f"  - provenance_accuracy:         {sm['provenance_accuracy']['numerator']}/{sm['provenance_accuracy']['denominator']} = {sm['provenance_accuracy']['value']}\n")
            f.write(f"  - semantic_evidence_precision: {sm['sample_based_semantic_evidence_precision']['numerator']}/{sm['sample_based_semantic_evidence_precision']['denominator']} = {sm['sample_based_semantic_evidence_precision']['value']}\n")
            f.write(f"  - recall:                      {sm['recall']}\n")
            f.write(f"  - f1:                          {sm['f1']}\n\n")

        # 5. Error Breakdown
        eb = metrics_doc["error_breakdown"]
        f.write("5. ERROR BREAKDOWN\n")
        f.write("-" * 50 + "\n")
        f.write("A. False Positive Categories (N=20 misclassifications):\n")
        for cat, count in eb["false_positive_categories"].items():
            f.write(f"  - {cat:<48}: {count}\n")
        f.write("\nB. Semantic Relevance Distribution (All N=45):\n")
        for rel, count in metrics_doc["semantic_relevance_breakdown"].items():
            f.write(f"  - {rel:<35}: {count}\n")
        f.write("\nC. Errors by Source:\n")
        for s_name, count in eb["errors_by_source"].items():
            f.write(f"  - {s_name:<25}: {count}\n")
        f.write("\nD. Errors by Extracted Evidence Type:\n")
        for et_name, count in eb["errors_by_evidence_type"].items():
            f.write(f"  - {et_name:<25}: {count}\n")
        f.write("\nE. Main Semantic Error Categories:\n")
        for k, v in eb["main_semantic_error_categories"].items():
            f.write(f"  - {k:<60}: {v}\n")
        f.write("\n")

        # 6. Interpretation
        interp = metrics_doc["interpretation"]
        f.write("6. QUALITATIVE & ARCHITECTURAL INTERPRETATION\n")
        f.write("-" * 50 + "\n")
        f.write(f"CTI_REALM:\n")
        f.write(f"  - Lexical Quality: {interp['cti_realm']['lexical_extraction_quality']}\n")
        f.write(f"  - Semantic Quality: {interp['cti_realm']['semantic_indicator_classification_quality']}\n\n")
        f.write(f"MITRE_ATTACK:\n")
        f.write(f"  - Structured Quality: {interp['mitre_attack']['structured_authoritative_extraction_quality']}\n\n")
        f.write(f"DIGITALSIDE:\n")
        f.write(f"  - Structured Quality: {interp['digitalside']['structured_extraction_quality']}\n")
        f.write(f"  - Ontology Weaknesses: {interp['digitalside']['ontology_and_type_classification_weaknesses']}\n\n")
        f.write(f"Overall Architectural Insight:\n")
        f.write(f"  {interp['overall_summary']}\n\n")

        # 7. Recall & F1 Limitations
        lim = metrics_doc["limitations"]
        f.write("7. RECALL & F1 LIMITATIONS\n")
        f.write("-" * 50 + "\n")
        f.write(f"  - Recall Status: {lim['recall_status']}\n")
        f.write(f"  - F1 Status:     {lim['f1_status']}\n")
        f.write(f"  - Rationale:     {lim['rationale']}\n")
        f.write("=" * 80 + "\n")

    print(f"[+] Written {metrics_txt_path}")

    # 3. Update outputs/evidence_quality_report.json
    report_json_path = os.path.join(outputs_dir, "evidence_quality_report.json")
    if os.path.exists(report_json_path):
        with open(report_json_path, "r", encoding="utf-8") as f:
            quality_report_doc = json.load(f)

        quality_report_doc["annotation_metrics"] = eval_result
        with open(report_json_path, "w", encoding="utf-8") as f:
            json.dump(quality_report_doc, f, indent=2, ensure_ascii=False)
        print(f"[+] Updated {report_json_path}")

    # 4. Update outputs/evidence_quality_report.txt
    report_txt_path = os.path.join(outputs_dir, "evidence_quality_report.txt")
    if os.path.exists(report_txt_path):
        with open(report_txt_path, "r", encoding="utf-8") as f:
            txt_lines = f.readlines()

        # Find section 1 and replace its lines
        new_txt_lines = []
        skip_section1 = False
        for line in txt_lines:
            if line.startswith("1. MANUAL ANNOTATION METRICS & GROUND-TRUTH STATUS"):
                skip_section1 = True
                new_txt_lines.append(line)
                new_txt_lines.append("-" * 50 + "\n")
                new_txt_lines.append(f"  - status                        : {eval_result['status']}\n")
                new_txt_lines.append(f"  - total_samples                 : {eval_result['total_samples']}\n")
                new_txt_lines.append(f"  - labeled_count                 : {eval_result['labeled_count']}\n")
                new_txt_lines.append(f"  - extraction_accuracy           : {ov['extraction_accuracy']['numerator']}/{ov['extraction_accuracy']['denominator']} = {ov['extraction_accuracy']['value']}\n")
                new_txt_lines.append(f"  - type_accuracy                 : {ov['type_accuracy']['numerator']}/{ov['type_accuracy']['denominator']} = {ov['type_accuracy']['value']}\n")
                new_txt_lines.append(f"  - normalization_accuracy        : {ov['normalization_accuracy']['numerator']}/{ov['normalization_accuracy']['denominator']} = {ov['normalization_accuracy']['value']}\n")
                new_txt_lines.append(f"  - entity_reference_accuracy     : {ov['entity_reference_accuracy']['numerator']}/{ov['entity_reference_accuracy']['denominator']} = {ov['entity_reference_accuracy']['value']}\n")
                new_txt_lines.append(f"  - provenance_accuracy           : {ov['provenance_accuracy']['numerator']}/{ov['provenance_accuracy']['denominator']} = {ov['provenance_accuracy']['value']}\n")
                new_txt_lines.append(f"  - semantic_evidence_precision   : {sp['numerator']}/{sp['denominator']} = {sp['value']}\n")
                new_txt_lines.append(f"  - extraction_recall             : {eval_result['extraction_recall']}\n")
                new_txt_lines.append(f"  - extraction_f1                 : {eval_result['extraction_f1']}\n\n")
                continue
            if skip_section1:
                if line.startswith("2. OCCURRENCE VS. UNIQUE COUNTS"):
                    skip_section1 = False
                    new_txt_lines.append(line)
                continue
            new_txt_lines.append(line)

        with open(report_txt_path, "w", encoding="utf-8") as f:
            f.writelines(new_txt_lines)
        print(f"[+] Updated {report_txt_path}")

    # Step 5: Post-execution hash check on manual_review_annotated.json
    hash_after = compute_sha256(annotated_json_path)
    print(f"[*] Post-run SHA256 of manual_review_annotated.json: {hash_after}")
    assert hash_before == hash_after, f"ERROR: manual_review_annotated.json hash changed! ({hash_before} != {hash_after})"
    print("[PASS] Integrity verified: outputs/manual_review_annotated.json is UNCHANGED.")

    return metrics_doc


if __name__ == "__main__":
    generate_baseline_metrics()
