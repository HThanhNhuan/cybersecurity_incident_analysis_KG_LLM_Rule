"""AW09 WP03 Recovery V2.1 — Versioned Telemetry Evidence Adapter (Read-Only Source Normalization).

Normalizes structured telemetry observations (e.g., datasets/app44d_splunk_parity/controlled_events.jsonl)
into provenance-preserving FLAT_ONLY evidence records without copying evaluation labels or target Sigma YAML.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

EVALUATION_ONLY_EVENT_KEYS = {"test_category", "scenario", "dataset_tag", "expected_match", "ground_truth"}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_controlled_telemetry_observations(
    dataset_path: Path,
    *,
    case_id: str,
    event_uids: Optional[List[str]] = None,
    dataset_type: str = "SYNTHETIC_CONTROLLED",
) -> List[Dict[str, Any]]:
    """Load structured telemetry events read-only, stripping evaluation labels and preserving provenance."""
    raw_bytes = dataset_path.read_bytes()
    dataset_sha256 = _sha256_bytes(raw_bytes)
    wanted_uids = set(event_uids) if event_uids else None

    records: List[Dict[str, Any]] = []
    for line in raw_bytes.decode("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        ev = json.loads(line)
        if ev.get("case_id") != case_id:
            continue
        uid = str(ev.get("event_uid") or "")
        if wanted_uids is not None and uid not in wanted_uids:
            continue

        # Strip evaluation-only keys so zero ground-truth labels leak
        obs = {k: v for k, v in ev.items() if k not in EVALUATION_ONLY_EVENT_KEYS}
        clauses: List[str] = []
        for fld in ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "TargetFilename", "TargetObject", "QueryName", "DestinationIp"):
            if fld in obs and obs[fld] is not None:
                val = str(obs[fld]).replace('"', '\\"')
                clauses.append(f'{fld} = "{val}"')

        canonical_text = f"Sysmon process_creation observed {' and '.join(clauses)}" if clauses else json.dumps(obs, sort_keys=True)
        ev_id = f"tel-v21-{uid.lower()}"
        records.append({
            "evidence_id": ev_id,
            "source": "app44d_controlled_events",
            "source_record_id": uid,
            "evidence_role": "observation",
            "evidence_type": "indicator",
            "origin": "FLAT_ONLY",
            "canonical_text": canonical_text,
            "raw_value": canonical_text,
            "provenance": {
                "dataset_path": str(dataset_path.as_posix()),
                "dataset_sha256": dataset_sha256,
                "dataset_type": dataset_type,
                "event_uid": uid,
                "case_id": case_id,
                "evaluation_labels_stripped": True,
            },
        })
    return records
