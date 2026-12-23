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
EXPORTS = DATA / "splunk_exports"

FILES = {
    "case_01_powershell_encoded": "splunk_matches_case01.csv",
    "case_02_scheduled_task": "splunk_matches_case02.csv",
    "case_03_c2_network_connection": "splunk_matches_case03.csv",
}

DETECTION_FIELDS = {
    "Image", "CommandLine", "DestinationIp", "DestinationPort"
}

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames, f"EMPTY_CSV: {path}"
        assert {"event_uid", "case_id"} <= set(reader.fieldnames), path
        return list(reader)

def main():
    events_path = DATA / "controlled_events.jsonl"
    manifest_path = DATA / "dataset_manifest.json"

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert sha256(events_path) == manifest["events_sha256"]

    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(events) == 45

    event_by_uid = {e["event_uid"]: e for e in events}
    assert len(event_by_uid) == 45

    splunk_matches = {}
    export_hashes = {}

    for case, filename in FILES.items():
        path = EXPORTS / filename
        rows = read_csv(path)
        ids = set()

        for row in rows:
            uid = row["event_uid"].strip()
            actual_case = row["case_id"].strip()

            assert actual_case == case, (filename, uid, actual_case)
            assert uid in event_by_uid, f"UNKNOWN_UID: {uid}"
            assert event_by_uid[uid]["case_id"] == case
            assert uid not in ids, f"DUPLICATE_UID: {uid}"
            ids.add(uid)

        splunk_matches[case] = ids
        export_hashes[filename] = sha256(path)

    assert [len(splunk_matches[c]) for c in FILES] == [3, 4, 4], (
        "UNEXPECTED_SPLUNK_MATCH_COUNTS"
    )

    rules = {
        case: load_validated_rule(ROOT, case)
        for case in FILES
    }

    results = []
    counts = Counter()
    by_case = {case: Counter() for case in FILES}

    for event in events:
        case = event["case_id"]
        uid = event["event_uid"]

        fields = {
            key: event[key]
            for key in DETECTION_FIELDS
            if key in event
        }

        decision = evaluate_event_tristate(
            rules[case], fields
        )

        python_status = decision.status
        splunk_status = (
            "MATCH" if uid in splunk_matches[case]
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

        result = {
            "event_uid": uid,
            "case_id": case,
            "test_category": event["test_category"],
            "scenario": event["scenario"],
            "EventID": event["EventID"],
            "python_status": python_status,
            "splunk_status": splunk_status,
            "parity": parity,
        }

        results.append(result)
        counts[parity] += 1
        by_case[case][parity] += 1

    assert sum(counts.values()) == 45

    comparable = counts["PARITY"] + counts["MISMATCH"]
    observed_parity = (
        counts["PARITY"] / comparable if comparable else None
    )

    # Only the PowerShell generated SPL adds EventID=1.
    # This restriction is applied to the domain-constrained analysis.
    constrained = [
        r for r in results
        if r["parity"] in {"PARITY", "MISMATCH"}
        and not (
            r["case_id"] == "case_01_powershell_encoded"
            and r["EventID"] != 1
        )
    ]

    constrained_matches = sum(
        r["parity"] == "PARITY" for r in constrained
    )

    constrained_parity = (
        constrained_matches / len(constrained)
        if constrained else None
    )

    counterexamples = [
        r for r in results if r["parity"] == "MISMATCH"
    ]

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )
    output = (
        ROOT / "outputs/experiments/app44d_splunk_parity_verified"
        / stamp
    )
    output.mkdir(parents=True, exist_ok=False)

    with (output / "per_event_comparison.csv").open(
        "w", encoding="utf-8", newline=""
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(results[0])
        )
        writer.writeheader()
        writer.writerows(results)

    (output / "counterexamples.json").write_text(
        json.dumps(counterexamples, indent=2),
        encoding="utf-8"
    )

    summary = {
        "experiment": "APP44D_D2_12",
        "status": "DIAGNOSTIC_ONLY",
        "splunk_version": "10.6.1.1",
        "splunk_build": "b2ae2962645c",
        "splunk_server": "Pro-HTN-Future",
        "splunk_index": "sigmagen_parity",
        "dataset_tag": "APP44D_D212_V1",
        "total_events": len(events),
        "splunk_matches": {
            case: sorted(ids)
            for case, ids in splunk_matches.items()
        },
        "counts": dict(counts),
        "counts_by_case": {
            case: dict(value)
            for case, value in by_case.items()
        },
        "comparable_events": comparable,
        "observed_parity": observed_parity,
        "domain_constrained_comparable": len(constrained),
        "domain_constrained_parity": constrained_parity,
        "dataset_sha256": sha256(events_path),
        "manifest_sha256": sha256(manifest_path),
        "splunk_export_sha256": export_hashes,
        "generated_spl_sha256": {
            case: sha256(
                ROOT / "outputs/rule_backend/cases"
                / case / "query.spl"
            )
            for case in FILES
        },
        "limitations": [
            "Synthetic controlled events only",
            "NO_MATCH requires verified complete ingestion and finished searches",
            "CSV exports are evidence of MATCH sets, not full job metadata",
            "Missing-field events are excluded from binary parity denominator",
            "Domain constraint only addresses known PowerShell EventID restriction",
            "No universal semantic equivalence proof",
            "No production detection-effectiveness claim",
        ],
    }

    (output / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    report = ROOT / (
        "docs/research/app44d/"
        "D2_12_SPLUNK_EXECUTION_PARITY.md"
    )

    if report.exists():
        raise FileExistsError(
            f"REPORT_ALREADY_EXISTS: {report}"
        )

    lines = [
        "# APP-4.4D D2.12 — Splunk Execution Parity",
        "",
        "## Environment",
        "",
        "- Splunk Enterprise: 10.6.1.1",
        "- Build: b2ae2962645c",
        "- Server: Pro-HTN-Future",
        "- Index: `sigmagen_parity`",
        "- Dataset: 45 synthetic controlled events",
        "- Evidence: exported Splunk CSV results",
        "- Status: DIAGNOSTIC_ONLY",
        "",
        "## Overall results",
        "",
        f"- PARITY: {counts['PARITY']}",
        f"- MISMATCH: {counts['MISMATCH']}",
        f"- INDETERMINATE: {counts['INDETERMINATE']}",
        f"- ERROR: {counts['ERROR']}",
        f"- Comparable events: {comparable}",
        f"- Observed parity: {observed_parity:.4%}",
        f"- EventID-constrained observed parity: "
        f"{constrained_parity:.4%}",
        "",
        "## Per-case results",
        "",
        "| Case | PARITY | MISMATCH | INDETERMINATE |",
        "|---|---:|---:|---:|",
    ]

    for case, values in by_case.items():
        lines.append(
            f"| {case} | {values['PARITY']} | "
            f"{values['MISMATCH']} | "
            f"{values['INDETERMINATE']} |"
        )

    lines += [
        "",
        "## Counterexamples",
        "",
    ]

    for item in counterexamples:
        lines.append(
            f"- `{item['event_uid']}`: {item['case_id']}, "
            f"scenario={item['scenario']}, "
            f"EventID={item['EventID']}, "
            f"Python={item['python_status']}, "
            f"Splunk={item['splunk_status']}"
        )

    lines += [
        "",
        "## Interpretation",
        "",
        "The PowerShell Sysmon pipeline adds EventID=1.",
        "The specification replay does not enforce this restriction.",
        "This produces a counterexample outside the constrained domain.",
        "The constrained result is finite observed parity, not a proof",
        "of universal equivalence or production readiness.",
        "",
        "## Reproducibility",
        "",
        "Dataset SHA256: `" + summary["dataset_sha256"] + "`",
        "",
        "### Splunk CSV hashes",
        "",
    ]

    for filename, digest in export_hashes.items():
        lines.append(f"- `{filename}`: `{digest}`")

    lines += [
        "",
        "### Generated SPL hashes",
        "",
    ]

    for case, digest in summary["generated_spl_sha256"].items():
        lines.append(f"- `{case}`: `{digest}`")

    lines += [
        "",
        "## Limitations",
        "",
    ]

    for limitation in summary["limitations"]:
        lines.append(f"- {limitation}")

    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("=== VERIFIED SPLUNK PARITY ===")
    print("Counts:", dict(counts))
    print("Comparable:", comparable)
    print("Observed parity:", observed_parity)
    print("Constrained parity:", constrained_parity)
    print("Per case:", {
        k: dict(v) for k, v in by_case.items()
    })
    print("Counterexamples:", counterexamples)
    print("ARTIFACTS:", output)
    print("REPORT:", report)

if __name__ == "__main__":
    main()
