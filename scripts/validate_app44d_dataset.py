"""Validate proposed APP-4.4D D1 JSONL structure; does not certify truth labels.

Usage: python scripts/validate_app44d_dataset.py path/to/events.jsonl
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

REQUIRED = {"event_id", "scenario_id", "label", "label_provenance", "origin", "split", "logsource", "normalized_fields", "raw_reference"}
LABELS = {"ATTACK", "BENIGN", "UNKNOWN"}
ORIGINS = {"SYNTHETIC_PROCEDURE_DERIVED", "REAL_LABELED", "REAL_UNLABELED", "OTHER_DISCLOSED"}
SPLITS = {"DEVELOPMENT", "HOLDOUT", "DIAGNOSTIC"}


def _nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def validate(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    ids, errors, count, labels, splits, categories = set(), [], 0, Counter(), Counter(), Counter()
    with path.open(encoding="utf-8-sig") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            count += 1
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"line {line_no}: invalid JSON: {exc.msg}")
                continue
            if not isinstance(event, dict):
                errors.append(f"line {line_no}: JSON object required")
                continue
            missing = REQUIRED - event.keys()
            if missing:
                errors.append(f"line {line_no}: missing keys {sorted(missing)}")
                continue
            eid = event["event_id"]
            if not _nonempty_string(eid):
                errors.append(f"line {line_no}: event_id must be nonempty string")
            elif eid in ids:
                errors.append(f"line {line_no}: duplicate event_id {eid!r}")
            else:
                ids.add(eid)
            if not _nonempty_string(event["scenario_id"]):
                errors.append(f"line {line_no}: scenario_id must be nonempty string")
            if event["label"] not in LABELS:
                errors.append(f"line {line_no}: invalid label")
            else:
                labels[event["label"]] += 1
            if event["origin"] not in ORIGINS:
                errors.append(f"line {line_no}: invalid origin")
            if event["split"] not in SPLITS:
                errors.append(f"line {line_no}: invalid split")
            else:
                splits[event["split"]] += 1
            if event["label"] in ("ATTACK", "BENIGN") and not _nonempty_string(event["label_provenance"]):
                errors.append(f"line {line_no}: binary label needs label_provenance")
            elif event["label_provenance"] is not None and not _nonempty_string(event["label_provenance"]):
                errors.append(f"line {line_no}: label_provenance must be string or null")
            ls = event["logsource"]
            if not isinstance(ls, dict) or not _nonempty_string(ls.get("category")) or not _nonempty_string(ls.get("product")):
                errors.append(f"line {line_no}: logsource category and product required")
            else:
                categories[ls["category"]] += 1
            if not isinstance(event["normalized_fields"], dict):
                errors.append(f"line {line_no}: normalized_fields must be object")
            if event["raw_reference"] is not None and not _nonempty_string(event["raw_reference"]):
                errors.append(f"line {line_no}: raw_reference must be string or null")
    if count == 0:
        errors.append("file contains zero events")
    return {"valid": not errors, "records": count, "labels": dict(labels), "splits": dict(splits), "categories": dict(categories), "errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl_path", type=Path)
    args = parser.parse_args()
    result = validate(args.jsonl_path)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    raise SystemExit(0 if result["valid"] else 1)


if __name__ == "__main__":
    main()
