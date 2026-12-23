import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from backend.rule_evaluation.ground_truth_builder import GroundTruthBuilder
from backend.rule_execution.app44d_mde_mapping import map_mde_process_event
from backend.rule_execution.app44d_pipeline import load_validated_rule
from backend.rule_execution.app44d_replay_adapter import evaluate_event_tristate

ROOT = Path.cwd()
CASES = [
    "case_01_powershell_encoded",
    "case_02_scheduled_task",
]
LIMIT = 5000

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    source = GroundTruthBuilder(ROOT).empirical_proc_file
    if not source.is_file():
        raise FileNotFoundError(source)

    rules = {
        case: load_validated_rule(ROOT, case)
        for case in CASES
    }

    results = {
        case: Counter() for case in CASES
    }

    mapping_stats = Counter()
    inspected = 0

    # No raw command lines or telemetry identifiers are persisted.
    with source.open(encoding="utf-8-sig") as f:
        for line in f:
            if inspected >= LIMIT:
                break
            if not line.strip():
                continue

            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("INVALID_SOURCE_RECORD")

            inspected += 1

            mapped = map_mde_process_event(event)
            mapping_stats[mapped.mapping_status] += 1

            for case, rule in rules.items():
                decision = evaluate_event_tristate(
                    rule, mapped.normalized_fields
                )
                results[case][decision.status] += 1

    if inspected == 0:
        raise ValueError("EMPTY_DATASET")

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )
    output = (
        ROOT / "outputs" / "experiments"
        / "app44d_mde_unlabeled" / stamp
    )

    summary = {}

    for case in CASES:
        counts = results[case]
        determinate = (
            counts["MATCH"] + counts["NO_MATCH"]
        )

        if sum(counts.values()) != inspected:
            raise ValueError(
                f"EVENT_ACCOUNTING_MISMATCH: {case}"
            )

        summary[case] = {
            "status_counts": dict(counts),
            "total_events": inspected,
            "determinate_events": determinate,
            "determinate_coverage": round(
                determinate / inspected, 6
            ),
            "ground_truth": "UNAVAILABLE",
            "precision": None,
            "recall": None,
            "f1": None,
        }

    manifest = {
        "experiment": "APP44D_D2_9",
        "status": "DIAGNOSTIC_ONLY",
        "evaluation_scope": "MDE_NORMALIZED_SPECIFICATION_REPLAY",
        "source": "DeviceProcessEvents",
        "records_inspected": inspected,
        "mapping_counts": dict(mapping_stats),
        "source_sha256": digest(source),
        "spec_sha256": {
            case: digest(
                ROOT / "outputs" / "rule_generation"
                / "examples" / case
                / "detection_specification.json"
            )
            for case in CASES
        },
        "limitations": [
            "Unlabeled telemetry; no TP/FP/FN/TN metrics",
            "MDE data is not verified Sysmon telemetry",
            "Specification-level replay only",
            "No SPL execution or EventID=1 verification",
            "Observed events are not proven representative",
        ],
    }

    output.mkdir(parents=True, exist_ok=False)

    for filename, content in (
        ("summary.json", summary),
        ("manifest.json", manifest),
    ):
        (output / filename).write_text(
            json.dumps(content, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    print("\n=== APP44D UNLABELED MDE REPLAY ===")
    print("Records:", inspected)
    print("Mapping:", dict(mapping_stats))

    for case, result in summary.items():
        print("\n", case)
        print("Statuses:", result["status_counts"])
        print(
            "Determinate coverage:",
            result["determinate_coverage"],
        )

    print("\nOutput:", output)
    print("Status: DIAGNOSTIC_ONLY")

if __name__ == "__main__":
    main()
