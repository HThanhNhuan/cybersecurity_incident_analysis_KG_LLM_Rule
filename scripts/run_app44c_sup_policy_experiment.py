from __future__ import annotations

import copy
import csv
import hashlib
import json
import platform
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from backend.detection_spec.draft_revision import (
    REVISION_POLICIES,
    RevisionOrchestrator,
    validate_spec,
    parse_draft_output,
    draft_sha256,
)
from scripts.app44c_sup_fixtures import (
    ANNOTATION_METHOD,
    CORPUS_VERSION,
    TICKET_ID,
    BUNDLE_ID,
    build_corpus,
    build_fixture_context,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification

ROOT = Path(__file__).resolve().parent.parent
OUT_ROOT = ROOT / "outputs" / "experiments" / "app44c_sup_controlled"

POLICIES = (
    "R0_NO_REVISION",
    "R1_SINGLE_REVISION",
    "R2_MAX_THREE_REVISIONS",
)

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def write_json(path: Path, value):
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )

def safe_average(values):
    return round(sum(values) / len(values), 4) if values else None

def main():
    corpus = build_corpus()
    assert len(corpus) == 27, "Unexpected corpus size"

    ids = [item["sample_id"] for item in corpus]
    assert len(ids) == len(set(ids)), "Duplicate sample IDs"

    assert {item["expected_label"] for item in corpus} == {
        "VALID", "INVALID", "AMBIGUOUS"
    }

    assert all(item["spec"] is not None for item in corpus), (
        "This runner requires parsed specs"
    )

    baseline = ROOT / "data" / "app.db"
    baseline_hash_before = sha256(baseline) if baseline.exists() else None

    rows = []
    details = []

    for item in corpus:
        sample_id = item["sample_id"]
        expected_label = item["expected_label"]

        reference_context = build_fixture_context()

        parsed_spec, boundary_status, boundary_error = parse_draft_output(
            copy.deepcopy(item["raw"]),
            TICKET_ID,
            BUNDLE_ID,
        )

        if boundary_status == "PARSED":
            assert parsed_spec is not None, sample_id

            initial = validate_spec(
                parsed_spec,
                copy.deepcopy(reference_context),
            )

        elif boundary_status == "SCHEMA_REJECTION":
            assert parsed_spec is None, sample_id

            initial = {
                "status": "REJECTED",
                "messages": [f"SCHEMA_REJECTION: {boundary_error}"],
                "confidence": None,
                "field_decisions": [],
                "applied_constraints": [],
            }

        else:
            raise RuntimeError(
                f"Unknown boundary status: {sample_id}, {boundary_status}"
            )

        for policy in POLICIES:
            spec = copy.deepcopy(parsed_spec)
            context = copy.deepcopy(reference_context)

            started = time.perf_counter()
            result = RevisionOrchestrator(policy).run(
                spec=spec,
                context=context,
                initial_validation=copy.deepcopy(initial),
                run_id=f"CONTROLLED-{sample_id}-{policy}",
                ticket_ref=sample_id,
            )
            elapsed_ms = round(
                (time.perf_counter() - started) * 1000, 3
            )

            attempts = result["attempts"]
            assert len(attempts) <= REVISION_POLICIES[policy], (
                f"Policy limit violated: {sample_id}, {policy}"
            )

            initial_status = initial["status"]
            final_status = result["final_status"]

            initially_verified = initial_status == "VERIFIED"
            finally_verified = final_status == "VERIFIED"

            # Only a rejected -> verified transition is recovery.
            recovered = not initially_verified and finally_verified

            preservations = [
                a["preservation"]
                for a in attempts
                if a.get("preservation") is not None
            ]

            # A final-attempt diagnostic; not proof of true
            # detection effectiveness.
            last_preservation = (
                preservations[-1] if preservations else None
            )

            rows.append({
                "sample_id": sample_id,
                "expected_label": expected_label,
                "expected_error_type": item.get("expected_error_type"),
                "expected_severity": item.get("expected_severity"),
                "policy": policy,
                "initial_status": initial_status,
                "final_status": final_status,
                "initially_verified": initially_verified,
                "finally_verified": finally_verified,
                "recovered": recovered,
                "attempt_count": len(attempts),
                "boundary_status": boundary_status,
                "boundary_error": boundary_error,
                "stop_reason": result["stop_reason"],
                "original_draft_sha256": result.get(
                    "original_draft_sha256"
                ),
                "final_draft_sha256": (
                    draft_sha256(result["final_spec"])
                    if result["final_spec"] is not None
                    else None
                ),
                "preserved_still_valid": (
                    last_preservation.get("preserved_still_valid")
                    if last_preservation else None
                ),
                "detection_weakened_proxy": (
                    last_preservation.get("detection_weakened")
                    if last_preservation else None
                ),
                "runtime_ms": elapsed_ms,
            })

            details.append({
                "sample_id": sample_id,
                "expected_label": expected_label,
                "policy": policy,
                "initial_validation": initial,
                "final_validation": result["final_validation"],
                "stop_reason": result["stop_reason"],
                "attempts": attempts,
            })

    assert len(rows) == len(corpus) * len(POLICIES)

    summary = []
    grouped = defaultdict(list)

    for row in rows:
        grouped[(row["policy"], "ALL")].append(row)
        grouped[
            (row["policy"], row["expected_label"])
        ].append(row)

    for (policy, label), group in sorted(grouped.items()):
        initially_rejected = [
            r for r in group if not r["initially_verified"]
        ]
        recovered_count = sum(r["recovered"] for r in group)

        summary.append({
            "policy": policy,
            "expected_label_group": label,
            "n": len(group),
            "initial_verified": sum(
                r["initially_verified"] for r in group
            ),
            "final_verified": sum(
                r["finally_verified"] for r in group
            ),
            "initial_rejected": len(initially_rejected),
            "recovered": recovered_count,
            "recovery_rate": (
                round(
                    recovered_count / len(initially_rejected),
                    4,
                )
                if initially_rejected else None
            ),
            "mean_attempts": safe_average(
                [r["attempt_count"] for r in group]
            ),
            "mean_runtime_ms": safe_average(
                [r["runtime_ms"] for r in group]
            ),
            "stop_reasons": dict(Counter(
                r["stop_reason"] for r in group
            )),
        })

    # Create a new directory; never overwrite prior results.
    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )
    output = OUT_ROOT / stamp
    output.mkdir(parents=True, exist_ok=False)

    with (output / "per_sample.csv").open(
        "w", newline="", encoding="utf-8-sig"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(rows)

    write_json(output / "attempt_details.json", details)
    write_json(output / "summary.json", summary)

    source_files = [
        "scripts/app44c_sup_fixtures.py",
        "backend/detection_spec/draft_revision.py",
        "backend/detection_spec/detection_spec_validator.py",
        "scripts/run_app44c_sup_policy_experiment.py",
    ]

    baseline_hash_after = (
        sha256(baseline) if baseline.exists() else None
    )

    assert baseline_hash_before == baseline_hash_after, (
        "Protected database hash changed during experiment"
    )

    manifest = {
        "experiment": "APP-4.4C-SUP R0/R1/R2",
        "evaluation_type": "CONTROLLED_DETERMINISTIC",
        "corpus_provenance": "RECONSTRUCTED_NOT_ORIGINAL_VERIFIED",
        "corpus_version": CORPUS_VERSION,
        "annotation_method": ANNOTATION_METHOD,
        "sample_count": len(corpus),
        "policy_count": len(POLICIES),
        "evaluation_count": len(rows),
        "python_version": platform.python_version(),
        "policies": dict(REVISION_POLICIES),
        "baseline_db_sha256_before": baseline_hash_before,
        "baseline_db_sha256_after": baseline_hash_after,
        "source_sha256": {
            p: sha256(ROOT / p) for p in source_files
        },
        "artifacts_sha256": {
            name: sha256(output / name)
            for name in (
                "per_sample.csv",
                "attempt_details.json",
                "summary.json",
            )
        },
        "limitations": [
            "Synthetic author-labelled reconstructed corpus",
            "Parsed-spec revision path; raw schema parsing not evaluated",
            "Deterministic repair engine, not LLM revision",
            "Validator acceptance is not detection accuracy",
            "Selection-count reduction is only a weakening proxy",
            "Runtime includes Python overhead, not production latency",
        ],
    }

    write_json(output / "manifest.json", manifest)

    print("\n=== EXPERIMENT FINISHED ===")
    print("Output:", output)
    print("Samples:", len(corpus))
    print("Evaluations:", len(rows))
    print("Baseline hash unchanged:", baseline_hash_before == baseline_hash_after)

    print("\n=== SUMMARY (ALL SAMPLES) ===")
    for item in summary:
        if item["expected_label_group"] == "ALL":
            print(
                item["policy"],
                "| final verified:", item["final_verified"],
                "/", item["n"],
                "| recovered:", item["recovered"],
                "| recovery rate:", item["recovery_rate"],
                "| mean attempts:", item["mean_attempts"],
            )

if __name__ == "__main__":
    main()
