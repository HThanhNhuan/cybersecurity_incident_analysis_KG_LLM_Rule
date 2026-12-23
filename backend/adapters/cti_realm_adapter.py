"""CTI-REALM Source Adapter.

Parses authentic data from inspect_evals/cti_realm across two strictly isolated collections:
1. cti_realm_reports (Narrative Corpus: reports.jsonl)
2. cti_realm_benchmark (Detection Benchmark: samples, answers, sigma_rules, telemetry metadata)

Enforces:
- Zero speculative report <-> sample joins.
- Deterministic 1-to-1 sample <-> answer joining on id.
- Candidate technique overlap metadata for Sigma rules without ground-truth relation fabrication.
- Complete provenance and hashes embedded in every RawSourceRecord.
"""

from __future__ import annotations

import glob
import json
import os
from typing import Any, Dict, Iterator, List, Optional

from backend.adapters.base_adapter import BaseSourceAdapter, RawSourceRecord
from backend.models.evidence import (
    EvidenceSource,
    RecordHashBasis,
    compute_record_hash,
)


class CTIRealmAdapter(BaseSourceAdapter):
    """Adapter for authentic CTI-REALM benchmark and narrative report datasets."""

    REPORTS_REL_PATH = "datasets/inspect_evals/src/inspect_evals/cti_realm/cti_reports/reports.jsonl"
    SAMPLES_REL_PATH = "datasets/inspect_evals/src/inspect_evals/cti_realm/data/dataset_samples_stratified_50.jsonl"
    ANSWERS_REL_PATH = "datasets/inspect_evals/src/inspect_evals/cti_realm/data/dataset_answers_stratified_50.jsonl"
    SIGMA_REL_PATH = "datasets/inspect_evals/src/inspect_evals/cti_realm/data/sigma_rules.json"
    TELEMETRY_GLOB = "datasets/inspect_evals/src/inspect_evals/cti_realm/docker/kusto_init/data/*.jsonl"
    REPO_REL_DIR = "datasets/inspect_evals"

    def __init__(self, workspace_root: Optional[str] = None, collection: str = "all"):
        super().__init__(workspace_root=workspace_root)
        self.collection = collection  # "all", "reports", or "benchmark"
        self._revision = self.get_git_commit(self.REPO_REL_DIR)

    def get_source_revision(self) -> Optional[str]:
        return self._revision

    def validate_source(self) -> bool:
        """Validate existence of all primary CTI-REALM files."""
        for rel_file in [self.REPORTS_REL_PATH, self.SAMPLES_REL_PATH, self.ANSWERS_REL_PATH, self.SIGMA_REL_PATH]:
            abs_path = os.path.join(self.workspace_root, rel_file)
            if not os.path.isfile(abs_path):
                return False
        return True

    def count_records(self) -> int:
        """Count total records across configured collections."""
        total = 0
        if self.collection in ("all", "reports"):
            total += self._count_reports()
        if self.collection in ("all", "benchmark"):
            total += self._count_benchmark()
        return total

    def _count_reports(self) -> int:
        abs_path = os.path.join(self.workspace_root, self.REPORTS_REL_PATH)
        count = 0
        with open(abs_path, "r", encoding="utf-8") as f:
            for _ in f:
                count += 1
        return count

    def _count_benchmark(self) -> int:
        # samples count + sigma rules count + telemetry tables count
        abs_samples = os.path.join(self.workspace_root, self.SAMPLES_REL_PATH)
        samples_cnt = 0
        with open(abs_samples, "r", encoding="utf-8") as f:
            for _ in f:
                samples_cnt += 1

        abs_sigma = os.path.join(self.workspace_root, self.SIGMA_REL_PATH)
        with open(abs_sigma, "r", encoding="utf-8") as f:
            sigma_cnt = len(json.load(f))

        telemetry_files = glob.glob(os.path.join(self.workspace_root, self.TELEMETRY_GLOB))
        return samples_cnt + sigma_cnt + len(telemetry_files)

    def iter_records(self) -> Iterator[RawSourceRecord]:
        """Iterate over RawSourceRecord instances according to collection setting."""
        if self.collection in ("all", "reports"):
            yield from self._iter_reports()
        if self.collection in ("all", "benchmark"):
            yield from self._iter_benchmark_samples()
            yield from self._iter_sigma_rules()
            yield from self._iter_telemetry_tables()

    def _iter_reports(self) -> Iterator[RawSourceRecord]:
        """Stream 37 authentic CTI narrative reports as RawSourceRecord."""
        abs_file = os.path.join(self.workspace_root, self.REPORTS_REL_PATH)
        file_hash = self.compute_file_sha256(self.REPORTS_REL_PATH)

        with open(abs_file, "r", encoding="utf-8") as f:
            for line in f:
                raw_report = json.loads(line)
                report_id = str(raw_report.get("id"))
                record_hash = compute_record_hash(line, basis=RecordHashBasis.RAW_JSONL_LINE)

                yield RawSourceRecord(
                    source=EvidenceSource.CTI_REALM,
                    source_collection="cti_realm_reports",
                    source_object_type="cti_report",
                    source_file=os.path.basename(self.REPORTS_REL_PATH),
                    source_path=self.REPORTS_REL_PATH,
                    source_revision=self._revision,
                    source_file_hash=file_hash,
                    source_record_hash=record_hash,
                    record_hash_basis=RecordHashBasis.RAW_JSONL_LINE,
                    hash_algorithm="sha256",
                    source_record_id=report_id,
                    source_url=raw_report.get("link"),
                    raw_record=raw_report,
                    raw_text=raw_report.get("content"),
                    metadata={
                        "title": raw_report.get("title"),
                        "tags": raw_report.get("tags", []),
                    },
                )

    def _iter_benchmark_samples(self) -> Iterator[RawSourceRecord]:
        """Stream benchmark evaluation scenarios joined 1-to-1 with answer objectives."""
        abs_samples = os.path.join(self.workspace_root, self.SAMPLES_REL_PATH)
        abs_answers = os.path.join(self.workspace_root, self.ANSWERS_REL_PATH)
        samples_file_hash = self.compute_file_sha256(self.SAMPLES_REL_PATH)

        # Load answers keyed by id for deterministic 1-to-1 pairing
        answers_map: Dict[str, str] = {}
        with open(abs_answers, "r", encoding="utf-8") as f:
            for line in f:
                a = json.loads(line)
                answers_map[str(a["id"])] = a.get("detection_description", "")

        with open(abs_samples, "r", encoding="utf-8") as f:
            for line in f:
                raw_sample = json.loads(line)
                sample_id = str(raw_sample["id"])
                record_hash = compute_record_hash(raw_sample, basis=RecordHashBasis.CANONICAL_JSON)
                answer_desc = answers_map.get(sample_id, "")

                yield RawSourceRecord(
                    source=EvidenceSource.CTI_REALM,
                    source_collection="cti_realm_benchmark",
                    source_object_type="benchmark_sample",
                    source_file=os.path.basename(self.SAMPLES_REL_PATH),
                    source_path=self.SAMPLES_REL_PATH,
                    source_revision=self._revision,
                    source_file_hash=samples_file_hash,
                    source_record_hash=record_hash,
                    record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                    hash_algorithm="sha256",
                    source_record_id=sample_id,
                    raw_record=raw_sample,
                    raw_text=answer_desc,
                    metadata={
                        "simulation": raw_sample.get("simulation"),
                        "ground_truth": raw_sample.get("ground_truth", {}),
                        "reference_queries": raw_sample.get("reference_queries", {}),
                        "detection_description": answer_desc,
                    },
                )

    def _iter_sigma_rules(self) -> Iterator[RawSourceRecord]:
        """Stream 162 Sigma detection rules with candidate overlap metadata."""
        abs_sigma = os.path.join(self.workspace_root, self.SIGMA_REL_PATH)
        file_hash = self.compute_file_sha256(self.SIGMA_REL_PATH)

        with open(abs_sigma, "r", encoding="utf-8") as f:
            rules = json.load(f)

        for idx, rule in enumerate(rules):
            rule_id = rule.get("path") or f"sigma_rule_{idx}"
            record_hash = compute_record_hash(rule, basis=RecordHashBasis.CANONICAL_JSON)

            yield RawSourceRecord(
                source=EvidenceSource.CTI_REALM,
                source_collection="cti_realm_benchmark",
                source_object_type="sigma_rule",
                source_file=os.path.basename(self.SIGMA_REL_PATH),
                source_path=self.SIGMA_REL_PATH,
                source_revision=self._revision,
                source_file_hash=file_hash,
                source_record_hash=record_hash,
                record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                hash_algorithm="sha256",
                source_record_id=rule_id,
                source_url=rule.get("url"),
                raw_record=rule,
                raw_text=rule.get("description"),
                metadata={
                    "title": rule.get("title"),
                    "techniques": rule.get("techniques", []),
                    "platform": rule.get("platform"),
                    "logsource": rule.get("logsource", {}),
                    "detection_snippet": rule.get("detection_snippet"),
                    "rule_path": rule.get("path"),
                },
            )

    def _iter_telemetry_tables(self) -> Iterator[RawSourceRecord]:
        """Stream schema/metadata records for the 12 Kusto telemetry tables."""
        telemetry_files = sorted(glob.glob(os.path.join(self.workspace_root, self.TELEMETRY_GLOB)))

        for tf in telemetry_files:
            rel_path = os.path.relpath(tf, self.workspace_root).replace("\\", "/")
            table_name = os.path.splitext(os.path.basename(tf))[0]
            file_hash = self.compute_file_sha256(rel_path)

            # Sample first line to inspect columns
            with open(tf, "r", encoding="utf-8") as f:
                first_line = f.readline()
                sample_obj = json.loads(first_line) if first_line else {}

            table_metadata = {
                "table_name": table_name,
                "file_size_bytes": os.path.getsize(tf),
                "columns": list(sample_obj.keys()),
            }
            record_hash = compute_record_hash(table_metadata, basis=RecordHashBasis.CANONICAL_JSON)

            yield RawSourceRecord(
                source=EvidenceSource.CTI_REALM,
                source_collection="cti_realm_benchmark",
                source_object_type="telemetry_table",
                source_file=os.path.basename(rel_path),
                source_path=rel_path,
                source_revision=self._revision,
                source_file_hash=file_hash,
                source_record_hash=record_hash,
                record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                hash_algorithm="sha256",
                source_record_id=table_name,
                raw_record=table_metadata,
                metadata=table_metadata,
            )

