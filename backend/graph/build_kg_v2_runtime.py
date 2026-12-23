"""Isolated Offline Builder & Exporter for Authoritative KG V2 Runtime Projection (AW09-WP02A.5-A5.1).

Preserves outputs/kg_v1_runtime untouched. Produces outputs/kg_v2_runtime/ with:
- runtime_nodes.jsonl
- runtime_edges.jsonl
- runtime_manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.graph.knowledge_graph_builder import KnowledgeGraphBuilder
from backend.graph.loaders.canonical_entity_loader import DEFAULT_CANONICAL_ENTITIES_PATH
from backend.graph.loaders.cti_realm_loader import DEFAULT_CATALOG_PATH
from backend.graph.loaders.mitre_stix_loader import DEFAULT_STIX_PATH

DEFAULT_KG_V2_OUTPUT_DIR = REPO_ROOT / "outputs" / "kg_v2_runtime"
DEFAULT_DETERMINISTIC_TIMESTAMP = "2026-10-09T00:00:00+00:00"

PROTECTED_OUTPUT_DIRS = (
    REPO_ROOT / "outputs" / "kg_v1_runtime",
    REPO_ROOT / "outputs" / "kg_eval_labels",
    REPO_ROOT / "outputs" / "retrieval_v1",
    REPO_ROOT / "outputs" / "v1_2_comparison",
    REPO_ROOT / "datasets",
    REPO_ROOT / "docs" / "frontend" / "aw09_runtime_generalization" / "wp02a" / "wp02a4",
)


def validate_v2_output_dir(output_dir: Path) -> Path:
    """Fail-closed guard preventing V2 export into protected V1 or historical locations (F06)."""
    resolved = Path(output_dir).resolve()
    for prot in PROTECTED_OUTPUT_DIRS:
        prot_res = prot.resolve()
        if resolved == prot_res or prot_res in resolved.parents:
            raise ValueError(f"PROTECTED_OUTPUT_DIRECTORY_FORBIDDEN: Refusing write to protected path '{resolved}' (protected: '{prot_res}').")
    return resolved


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def build_and_export_kg_v2_runtime(
    output_dir: Optional[Path] = None,
    *,
    deterministic_timestamp: str = DEFAULT_DETERMINISTIC_TIMESTAMP,
) -> Dict[str, Any]:
    """Build KG V2 runtime projection and export deterministic JSONL + manifest."""
    out_path = validate_v2_output_dir(Path(output_dir) if output_dir else DEFAULT_KG_V2_OUTPUT_DIR)
    out_path.mkdir(parents=True, exist_ok=True)

    builder = KnowledgeGraphBuilder(
        projection_version="v2",
        deterministic_timestamp=deterministic_timestamp,
        canonical_include_strong=False,
        canonical_resolution_mode="deterministic",
    )
    rt_graph = builder.build_runtime_graph()
    raw_manifest = rt_graph.serialize(out_path)

    source_hashes = {
        "enterprise_attack_stix_sha256": _sha256_file(DEFAULT_STIX_PATH),
        "evidence_catalog_cache_sha256": _sha256_file(DEFAULT_CATALOG_PATH),
        "canonical_entities_v1_2_sha256": _sha256_file(DEFAULT_CANONICAL_ENTITIES_PATH),
    }
    deterministic_content_payload = {
        "artifact_version": "kg_v2_runtime",
        "nodes_file_hash": raw_manifest["nodes_file_hash"],
        "edges_file_hash": raw_manifest["edges_file_hash"],
        "total_nodes": raw_manifest["total_nodes"],
        "total_edges": raw_manifest["total_edges"],
        "source_hashes": source_hashes,
    }
    deterministic_content_sha256 = hashlib.sha256(
        json.dumps(deterministic_content_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    manifest = {
        "artifact_version": "kg_v2_runtime",
        "projection_version": "v2",
        "build_timestamp_volatile": datetime.now(timezone.utc).isoformat(),
        "deterministic_timestamp": deterministic_timestamp,
        "deterministic_content_sha256": deterministic_content_sha256,
        "builder_configuration": {
            "projection_version": "v2",
            "canonical_resolution_mode": "deterministic",
            "canonical_include_strong": False,
            "load_full_catalog_evidence": True,
            "physical_bgt_isolation": True,
        },
        "source_hashes": source_hashes,
        "total_nodes": raw_manifest["total_nodes"],
        "total_edges": raw_manifest["total_edges"],
        "operational_edges": raw_manifest["operational_edges"],
        "reference_edges": raw_manifest["reference_edges"],
        "evaluation_only_edges": 0,
        "raw_artifact_physically_isolated": True,
        "nodes_file": raw_manifest["nodes_file"],
        "nodes_file_hash": raw_manifest["nodes_file_hash"],
        "edges_file": raw_manifest["edges_file"],
        "edges_file_hash": raw_manifest["edges_file_hash"],
        "stats": raw_manifest["stats"],
    }
    manifest_file = out_path / "runtime_manifest.json"
    manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and export isolated KG V2 runtime projection.")
    parser.add_argument("--output-dir", type=str, default=str(DEFAULT_KG_V2_OUTPUT_DIR))
    args = parser.parse_args()
    manifest = build_and_export_kg_v2_runtime(Path(args.output_dir))
    print(
        json.dumps(
            {
                "artifact_version": manifest["artifact_version"],
                "total_nodes": manifest["total_nodes"],
                "total_edges": manifest["total_edges"],
                "nodes_file_hash": manifest["nodes_file_hash"],
                "edges_file_hash": manifest["edges_file_hash"],
                "deterministic_content_sha256": manifest["deterministic_content_sha256"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
