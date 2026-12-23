import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from backend.rule_evaluation.ground_truth_builder import GroundTruthBuilder
from backend.rule_evaluation.app44d_metrics_adapter import aggregate_replay_traces
from backend.rule_execution.app44d_pipeline import (
    load_validated_rule,
    replay_events,
)

ROOT = Path.cwd()
CASES = {
    "case_01_powershell_encoded": {
        "category": "process_creation",
        "product": "windows",
        "service": "sysmon",
    },
    "case_02_scheduled_task": {
        "category": "process_creation",
        "product": "windows",
        "service": "sysmon",
    },
    "case_03_c2_network_connection": {
        "category": "network_connection",
        "product": "windows",
        "service": "sysmon",
    },
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )


def main():
    events, benchmark_manifest = GroundTruthBuilder(
        ROOT
    ).build_controlled_benchmark()

    assert len(events) == 15, (
        f"Benchmark changed: expected 15, got {len(events)}"
    )

    # Verify independent, unique benchmark event identities.
    ids = [e.benchmark_event_id for e in events]
    assert len(ids) == len(set(ids)), "Duplicate event IDs"

    # The profile is experimental metadata, not observed logsource.
    for event in events:
        targets = event.target_case_ids
        if len(targets) != 1 or targets[0] not in CASES:
            raise ValueError(
                f"Unexpected target case: {event.benchmark_event_id}"
            )

    # Preflight all rules before creating any outputs.
    rules = {}
    source_hashes = {}

    for case_id, profile in CASES.items():
        rule = load_validated_rule(ROOT, case_id)

        # Fail closed if the frozen rule and declared
        # controlled-test profile are not compatible.
        for key in ("category", "product", "service"):
            value = rule.logsource.get(key)
            if value is not None and profile.get(key) != value:
                raise ValueError(
                    f"LOGSOURCE_PROFILE_MISMATCH: {case_id}: "
                    f"{key}={value!r}"
                )

        dataset = rule.logsource.get("dataset")
        if dataset is not None and profile.get("dataset") != dataset:
            raise ValueError(
                f"LOGSOURCE_PROFILE_MISMATCH: {case_id}: "
                f"dataset={dataset!r}"
            )

        rules[case_id] = rule

        spec_path = (
            ROOT / "outputs" / "rule_generation"
            / "examples" / case_id
            / "detection_specification.json"
        )
        source_hashes[case_id] = sha256(spec_path)

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )
    out = (
        ROOT / "outputs" / "experiments"
        / "app44d_controlled" / stamp
    )
    out.mkdir(parents=True, exist_ok=False)

    all_results = {}

    for case_id, rule in rules.items():
        subset = [
            ev for ev in events
            if case_id in ev.target_case_ids
        ]

        def controlled_source(ev):
            # Explicit experimental case profile.
            # Not empirical event logsource evidence.
            return CASES[ev.target_case_ids[0]]

        traces = replay_events(
            rule, subset, controlled_source
        )

        for row in traces:
            row["case_id"] = case_id
            row["logsource_evidence"] = (
                "CONTROLLED_CASE_PROFILE_ONLY"
            )

        result = aggregate_replay_traces(traces)

        case_dir = out / case_id
        case_dir.mkdir()

        with (case_dir / "per_event_trace.jsonl").open(
            "w", encoding="utf-8"
        ) as f:
            for row in traces:
                f.write(
                    json.dumps(row, ensure_ascii=False)
                    + "\n"
                )

        write_json(case_dir / "metrics.json", result)
        all_results[case_id] = result

        print(
            case_id,
            "| events:", len(subset),
            "| evaluated:", result["evaluated_events"],
            "| CM:", result["confusion_matrix"],
        )

    write_json(
        out / "manifest.json",
        {
            "experiment": "APP44D_D3_5",
            "status": "DIAGNOSTIC_ONLY",
            "evaluation_scope": (
                "SPECIFICATION_LEVEL_CONTROLLED_REPLAY"
            ),
            "telemetry_source": (
                "CONTROLLED_PROCEDURE_DERIVED_FIXTURES"
            ),
            "logsource_mapping": (
                "EXPLICIT_CASE_PROFILE_NOT_EMPIRICALLY_VERIFIED"
            ),
            "benchmark_manifest": benchmark_manifest,
            "benchmark_event_count": len(events),
            "benchmark_labels": dict(Counter(
                e.ground_truth_label.value for e in events
            )),
            "case_profiles": CASES,
            "source_spec_sha256": source_hashes,
            "limitations": [
                "Controlled synthetic benchmark, not production telemetry",
                "Event logsource inferred from declared controlled case profile",
                "Specification-level replay, not direct Sigma/SIEM execution",
                "No independent post-generation leakage clearance",
                "Small dataset; metrics are descriptive only",
            ],
        },
    )

    write_json(out / "summary.json", all_results)

    print("\nEXPERIMENT COMPLETE")
    print("Output:", out)
    print("Status: DIAGNOSTIC_ONLY")


if __name__ == "__main__":
    main()
