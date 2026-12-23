import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from backend.rule_execution.app44d_pipeline import load_validated_rule
from backend.rule_execution.app44d_replay_adapter import evaluate_event_tristate

ROOT = Path.cwd()
DATA = ROOT / "datasets/app44d_splunk_parity"
EVENTS = DATA / "controlled_events.jsonl"
MANIFEST = DATA / "dataset_manifest.json"

# Transcribed from successful Splunk Web searches.
# Three searches used identical index/dataset/case scoping.
SPLUNK_MATCHES = {
    "case_01_powershell_encoded": {
        "SGD212_001", "SGD212_002", "SGD212_003",
    },
    "case_02_scheduled_task": {
        "SGD212_016", "SGD212_017",
        "SGD212_018", "SGD212_027",
    },
    "case_03_c2_network_connection": {
        "SGD212_031", "SGD212_032",
        "SGD212_033", "SGD212_042",
    },
}

DETECTION_FIELDS = {
    "Image", "CommandLine", "DestinationIp", "DestinationPort",
}

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert sha256(EVENTS) == manifest["events_sha256"], (
        "DATASET_HASH_MISMATCH"
    )

    events = [
        json.loads(line)
        for line in EVENTS.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    assert len(events) == 45
    assert len({e["event_uid"] for e in events}) == 45

    rules = {
        case: load_validated_rule(ROOT, case)
        for case in SPLUNK_MATCHES
    }

    by_case = {
        case: {
            e["event_uid"]
            for e in events
            if e["case_id"] == case
        }
        for case in SPLUNK_MATCHES
    }

    for case, matches in SPLUNK_MATCHES.items():
        assert len(by_case[case]) == 15, case
        assert matches <= by_case[case], (
            f"UNKNOWN_SPLUNK_EVENT: {case}"
        )

    rows = []
    stats = Counter()

    for event in events:
        case = event["case_id"]
        uid = event["event_uid"]

        fields = {
            k: v for k, v in event.items()
            if k in DETECTION_FIELDS
        }

        decision = evaluate_event_tristate(rules[case], fields)
        python_status = decision.status

        splunk_status = (
            "MATCH" if uid in SPLUNK_MATCHES[case]
            else "NO_MATCH"
        )

        if python_status == "INDETERMINATE":
            parity = "INDETERMINATE"
        elif python_status == "ERROR":
            parity = "ERROR"
        elif python_status == splunk_status:
            parity = "PARITY"
        else:
            parity = "MISMATCH"

        row = {
            "event_uid": uid,
            "case_id": case,
            "test_category": event["test_category"],
            "scenario": event["scenario"],
            "EventID": event["EventID"],
            "python_status": python_status,
            "splunk_status": splunk_status,
            "parity": parity,
        }

        rows.append(row)
        stats[parity] += 1

    assert sum(stats.values()) == 45

    comparable = stats["PARITY"] + stats["MISMATCH"]
    observed_parity = (
        stats["PARITY"] / comparable
        if comparable else None
    )

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    output = (
        ROOT / "outputs/experiments"
        / "app44d_splunk_parity" / stamp
    )
    output.mkdir(parents=True, exist_ok=False)

    with (output / "per_event_comparison.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    counterexamples = [
        row for row in rows if row["parity"] == "MISMATCH"
    ]

    (output / "counterexamples.json").write_text(
        json.dumps(counterexamples, indent=2),
        encoding="utf-8",
    )

    summary = {
        "experiment": "APP44D_D2_12",
        "status": "DIAGNOSTIC_ONLY",
        "dataset_sha256": sha256(EVENTS),
        "total_events": len(events),
        "splunk_matches": {
            case: sorted(matches)
            for case, matches in SPLUNK_MATCHES.items()
        },
        "splunk_result_source": (
            "Manual transcription of three completed Splunk Web "
            "search results; not an automated REST export"
        ),
        "counts": dict(stats),
        "comparable_events": comparable,
        "observed_parity": observed_parity,
        "generated_spl_sha256": {
            case: sha256(
                ROOT / "outputs/rule_backend/cases"
                / case / "query.spl"
            )
            for case in SPLUNK_MATCHES
        },
        "splunk_version": "NOT_RECORDED",
        "limitations": [
            "Finite synthetic controlled dataset",
            "Splunk results manually transcribed from screenshots",
            "NO_MATCH inferred only under completed search and full ingestion",
            "No equivalence proof over all possible events",
            "No production telemetry detection-performance claim",
        ],
    }

    (output / "summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )

    print("\n=== D2.12 SPLUNK EXECUTION PARITY ===")
    print("Total events:", len(events))
    print("Counts:", dict(stats))
    print("Comparable events:", comparable)
    print("Observed parity:", observed_parity)

    print("\n=== COUNTEREXAMPLES ===")
    for row in counterexamples:
        print(
            row["event_uid"],
            row["case_id"],
            row["scenario"],
            "Python:", row["python_status"],
            "Splunk:", row["splunk_status"],
        )

    print("\n=== INDETERMINATE EVENTS ===")
    for row in rows:
        if row["parity"] == "INDETERMINATE":
            print(row["event_uid"], row["scenario"])

    print("\nOUTPUT:", output)
    print("STATUS: DIAGNOSTIC_ONLY")

if __name__ == "__main__":
    main()
