"""AW09-WP02A.3-B1 Unit Tests: Runtime-Safe Projection, Isolation & MDE/Replay Hardening.

Covers Section 7 Parts B and D (MDE mapping & replay boundaries) plus Reviewer Findings B1-F03, B1-F04.
Zero external network or LLM calls; zero writes to protected files.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.application.services.evaluation_workflow_service import EvaluationWorkflowService
from backend.application.services.replay_workflow_service import ReplayWorkflowService
from backend.models.evidence import EvidenceProvenance, EvidenceRole, EvidenceSource, EvidenceType, UnifiedEvidenceRecord
from backend.persistence.database import Base
from backend.persistence.models import (
    DetectionSpecificationRecord,
    GenerationRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
)
from backend.rule_execution.app44d_mde_mapping import (
    MDEFileEventNormalizer,
    map_mde_file_event,
    map_mde_process_event,
)
from backend.services.bm25_retriever import BM25Retriever
from backend.services.dense_retriever import DenseRetriever
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import (
    HybridRetrievalService,
    is_prohibited_runtime_evidence,
    sanitize_canonical_entity_record,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def isolated_session(tmp_path: Path) -> Session:
    db_file = tmp_path / "wp02a3_proj_replay.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(engine)
    sess = sessionmaker(bind=engine)()
    try:
        yield sess
    finally:
        sess.close()


# =============================================================================
# PART B: RETRIEVAL & KG RUNTIME-SAFE PROJECTION
# =============================================================================


def test_real_retrieval_runtime_loader_excludes_all_218_bgt_and_reproduces_b0_queries() -> None:
    """Real RetrievalRuntimeLoader strips all 218 BGT records, preserves 11,321 safe records, and aligns dense."""
    RetrievalRuntimeLoader.reset_cache()
    retriever = RetrievalRuntimeLoader.load_retrieval_service(REPO_ROOT, use_cache=False)
    meta = retriever.runtime_projection_metadata

    assert meta["raw_catalog_records"] == 11539
    assert meta["prohibited_excluded_records"] == 218
    assert meta["runtime_indexed_records"] == 11321
    assert meta["canonical_entities_stripped_refs"] == 39
    assert meta["dense_component_status"] == "AVAILABLE_ALIGNED"
    assert meta["dense_alignment_verified"] is True
    assert meta["sliced_runtime_vectors"] == 11321
    assert meta["raw_artifact_physically_isolated"] is False
    assert meta["in_memory_projected_clean"] is True

    # Ensure zero benchmark_ground_truth records in Exact/BM25/Dense catalogs
    for rec in retriever.exact_retriever.evidence_records:
        assert not is_prohibited_runtime_evidence(rec)
    if retriever.dense_retriever is not None:
        assert len(retriever.dense_retriever.evidence_records) == 11321

    # Reproduce both B0 leakage queries -> zero prohibited results returned
    for leak_query in (
        "benchmark_ground_truth expected_sigma_rule powershell encoded",
        "Benchmark ground truth expected attack technique T1059.001 schtasks",
    ):
        results, trace = retriever.retrieve(query_text=leak_query, top_k=20)
        assert len(results) > 0
        for r in results:
            cat_rec = retriever.exact_retriever.evidence_by_id.get(r.evidence_id)
            assert cat_rec is not None
            assert not is_prohibited_runtime_evidence(cat_rec)
            assert "benchmark_ground_truth" not in [str(f).lower() for f in (r.quality_flags or [])]
        assert trace.get("runtime_isolation", {}).get("blocked_prohibited_ids", []) == []


def test_real_runtime_graph_loader_projects_standard_and_strong_cleanly() -> None:
    """RuntimeGraphLoader projects out all 218 BGT EvidenceNodes for both standard and strong KG dirs."""
    RuntimeGraphLoader.reset_cache()
    for rel_dir, expected_raw, expected_clean in [
        ("outputs/kg_v1_runtime", 15418, 15200),
        ("outputs/kg_strong_eval/runtime_strong", 15453, 15235),
    ]:
        rg = RuntimeGraphLoader.load_runtime_graph(REPO_ROOT, runtime_dir_rel=rel_dir, force_reload=True)
        assert len(rg.nodes) == expected_clean
        for nid, node in rg.nodes.items():
            assert getattr(node, "evidence_role", None) != "benchmark_ground_truth"
            assert getattr(node, "node_type", None) != "benchmark_scenario"
        proj = rg.stats
        assert proj["raw_artifact_total_nodes"] == expected_raw
        assert proj["projected_bgt_evidence_nodes_excluded"] == 218
        assert proj["raw_artifact_physically_isolated"] is False
        assert proj["in_memory_projected_clean"] is True


def test_defense_in_depth_filters_mixed_entities_and_missing_provenance() -> None:
    """HybridRetrievalService excludes prohibited roles/flags/provenance and sanitizes mixed canonical entities."""
    safe_rec = UnifiedEvidenceRecord(
        evidence_id="ev-safe-1",
        source=EvidenceSource.MITRE_ATTACK,
        evidence_type=EvidenceType.DETECTION,
        evidence_role=EvidenceRole.REFERENCE_KNOWLEDGE,
        raw_value="powershell.exe -EncodedCommand",
        normalized_value="powershell.exe",
        context="Legitimate reference knowledge from MITRE ATT&CK.",
        provenance=EvidenceProvenance(
            source=EvidenceSource.MITRE_ATTACK,
            source_collection="mitre_attack",
            source_object_type="detection",
            source_file="mitre.json",
            source_path="outputs/mitre.json",
            original_value="powershell.exe",
            source_record_hash="a" * 64,
        ),
    )
    bgt_rec = UnifiedEvidenceRecord(
        evidence_id="ev-bgt-leak",
        source=EvidenceSource.CTI_REALM,
        evidence_type=EvidenceType.OBSERVATION,
        evidence_role=EvidenceRole.BENCHMARK_GROUND_TRUTH,
        raw_value="powershell.exe -EncodedCommand secret ground truth",
        normalized_value="powershell.exe",
        context="Benchmark ground truth answer.",
        provenance=EvidenceProvenance(
            source=EvidenceSource.CTI_REALM,
            source_collection="cti_realm_benchmark",
            source_object_type="ground_truth",
            source_file="gt.json",
            source_path="outputs/gt.json",
            original_value="powershell.exe",
            source_record_hash="b" * 64,
        ),
    )
    assert is_prohibited_runtime_evidence(safe_rec) is False
    assert is_prohibited_runtime_evidence(bgt_rec) is True

    sanitized = sanitize_canonical_entity_record(
        {
            "canonical_id": "ent-1",
            "source_evidence_ids": ["ev-safe-1", "ev-bgt-leak"],
            "source_names": ["mitre", "benchmark_ground_truth"],
            "quality_flags": ["benchmark_ground_truth_linked"],
            "aliases": ["powershell.exe"],
        },
        prohibited_evidence_ids={"ev-bgt-leak"},
        safe_evidence_by_id={"ev-safe-1": safe_rec},
    )
    assert sanitized is not None
    assert sanitized["source_evidence_ids"] == ["ev-safe-1"]
    assert "benchmark_ground_truth" not in sanitized["source_names"]

    # Defense-in-depth inside HybridRetrievalService even if BM25/Exact held bgt_rec
    class _EmptyDense:
        def retrieve(self, *args, **kwargs):
            return []

    svc = HybridRetrievalService(
        exact_retriever=ExactMatchRetriever([safe_rec, bgt_rec]),
        bm25_retriever=BM25Retriever([safe_rec, bgt_rec]),
        dense_retriever=_EmptyDense(),
        prohibited_evidence_ids={"ev-bgt-leak"},
        enforce_runtime_isolation=True,
    )
    res, trace = svc.retrieve(query_text="powershell.exe -EncodedCommand", top_k=5)
    assert [r.evidence_id for r in res] == ["ev-safe-1"]
    assert "ev-bgt-leak" in trace["runtime_isolation"]["blocked_prohibited_ids"]


# =============================================================================
# PART D: MDE MAPPING (B1-F03, B1-F04) & REPLAY BOUNDARIES
# =============================================================================


def test_mde_file_event_mapping_semantics_and_negative_controls() -> None:
    """Verify B1-F03 (no Timestamp->CreationUtcTime fabrication) and B1-F04 conservative path & precedence rules."""
    # 1. Complete MDE DeviceFileEvents row (FolderPath already terminates in FileName, EventTimestamp separate)
    res_complete = map_mde_file_event(
        {
            "FolderPath": r"C:\Users\Public\payload.dll",
            "FileName": "payload.dll",
            "InitiatingProcessFolderPath": r"C:\Windows\System32\rundll32.exe",
            "InitiatingProcessFileName": "rundll32.exe",
            "InitiatingProcessCommandLine": "rundll32.exe payload.dll,Entry",
            "Timestamp": "2026-10-15T12:00:00Z",
        }
    )
    assert res_complete.normalized_fields["TargetFilename"] == r"C:\Users\Public\payload.dll"
    assert res_complete.normalized_fields["Image"] == r"C:\Windows\System32\rundll32.exe"
    assert res_complete.normalized_fields["EventTimestamp"] == "2026-10-15T12:00:00Z"
    assert "CreationUtcTime" not in res_complete.normalized_fields
    assert res_complete.provenance["CreationUtcTime"] == "UNMAPPED"

    # 2. Rename row with directory-only PreviousFolderPath + PreviousFileName
    res_rename = map_mde_file_event(
        {
            "FolderPath": r"C:\Temp\renamed.exe",
            "FileName": "renamed.exe",
            "PreviousFolderPath": r"C:\Temp",
            "PreviousFileName": "orig.exe",
            "InitiatingProcessFolderPath": r"C:\Windows\explorer.exe",
            "InitiatingProcessFileName": "explorer.exe",
        }
    )
    assert res_rename.normalized_fields["PreviousTargetFilename"] == r"C:\Temp\orig.exe"

    # 3. B1-F04 negative controls:
    # (a) Conflicting full path + filename
    res_conflict = map_mde_file_event({"FolderPath": r"C:\Windows\System32\cmd.exe", "FileName": "evil.exe"})
    assert "TargetFilename" not in res_conflict.normalized_fields

    # (b) Missing filename with directory-only path
    res_dir_only = map_mde_file_event({"FolderPath": "C:\\Temp\\"})
    assert "TargetFilename" not in res_dir_only.normalized_fields

    # (c) Filename containing path separators
    res_sep_fn = map_mde_file_event({"FolderPath": r"C:\Temp", "FileName": r"sub\evil.exe"})
    assert "TargetFilename" not in res_sep_fn.normalized_fields

    # (d) Incomplete rename metadata
    res_inc_ren = map_mde_file_event({"FolderPath": r"C:\Temp\a.exe", "FileName": "a.exe", "PreviousFolderPath": r"C:\Temp"})
    assert "PreviousTargetFilename" not in res_inc_ren.normalized_fields
    assert res_inc_ren.provenance["PreviousTargetFilename"] == "UNMAPPED_INCOMPLETE_RENAME"

    # (e) Non-filesystem Exchange mailbox string
    res_email = map_mde_file_event(
        {"FolderPath": "margaret.smith@testcorp.onmicrosoft.com", "FileName": "mark.smith@testcorp.onmicrosoft.com"}
    )
    assert "TargetFilename" not in res_email.normalized_fields

    # 4. B1-F04 raw passthrough precedence: raw CreationUtcTime/TargetFilename must NOT override MDE mapping
    norm = MDEFileEventNormalizer()
    out, prov = norm.normalize_record(
        {
            "FolderPath": r"C:\Windows\System32\cmd.exe",
            "FileName": "spoof.exe",
            "TargetFilename": r"C:\Spoofed\override.exe",
            "CreationUtcTime": "2099-01-01T00:00:00Z",
            "Timestamp": "2026-10-15T12:00:00Z",
        },
        required_fields=["TargetFilename", "CreationUtcTime"],
    )
    assert "TargetFilename" not in out
    assert "CreationUtcTime" not in out
    assert prov["CreationUtcTime"] == "UNMAPPED"
    assert out["EventTimestamp"] == "2026-10-15T12:00:00Z"

    # Existing map_mde_process_event preserved intact
    proc_res = map_mde_process_event(
        {"FolderPath": r"C:\Windows\System32\cmd.exe", "FileName": "cmd.exe", "ProcessCommandLine": "cmd.exe /c whoami"}
    )
    assert proc_res.normalized_fields["Image"] == r"C:\Windows\System32\cmd.exe"


def _create_rule_with_spec(
    session: Session,
    *,
    logical_rule_id: str,
    title: str,
    category: str,
    selection_conditions: List[Dict[str, Any]],
    required_fields: List[str],
) -> SigmaRuleRecord:
    tk = SecurityTicketRecord(
        id=f"tk-{logical_rule_id}",
        ticket_id=f"TK-{logical_rule_id}",
        title=title,
        severity="high",
        status="INGESTED",
        raw_content=title,
        raw_hash=hashlib.sha256(title.encode()).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    session.add(tk)
    run_rec = GenerationRunRecord(
        id=f"run-{logical_rule_id}",
        ticket_id=tk.id,
        mode="LIVE_TEST",
        status="COMPLETED",
        current_stage="COMPLETED",
    )
    session.add(run_rec)
    spec = DetectionSpecificationRecord(
        id=f"spec-{logical_rule_id}",
        generation_run_id=run_rec.id,
        title=title,
        validation_status="VERIFIED",
        validated_confidence=0.9,
        attack_techniques=[],
        log_source={"category": category, "product": "windows"},
        selection_conditions=selection_conditions,
        filters=[],
        condition="sel_1",
        spec_hash=hashlib.sha256(f"{logical_rule_id}:{title}".encode()).hexdigest(),
    )
    session.add(spec)
    rule = SigmaRuleRecord(
        id=f"rule-{logical_rule_id}",
        detection_specification_id=spec.id,
        generation_run_id=run_rec.id,
        logical_rule_id=logical_rule_id,
        title=title,
        level="high",
        sigma_yaml=f"title: {title}\n",
        artifact_path="synthetic.yml",
        artifact_sha256="a" * 64,
        status="COMPILED",
        authoritative_case_id=None,
    )
    session.add(rule)
    session.commit()
    return rule


def test_replay_distinguishes_failure_modes_and_blocks_case_hijacking(isolated_session: Session, tmp_path: Path) -> None:
    """Verify UNSUPPORTED_DATASET, MISSING_DATASET, NORMALIZATION_FAILURE, EXECUTION_FAILURE, file_event replay, and null evaluation."""
    replay_svc = ReplayWorkflowService(isolated_session, repo_root=REPO_ROOT)

    # 1. Unsupported category (registry_event) -> TOOL_ERROR / UNSUPPORTED_DATASET (no silent process fallback)
    r_reg = _create_rule_with_spec(
        isolated_session,
        logical_rule_id="LR-CUSTOM-REG-01",
        title="Custom Registry Rule",
        category="registry_event",
        required_fields=["TargetObject"],
        selection_conditions=[{"selection_id": "sel_1", "field": "TargetObject", "operator": "contains", "value": "Run"}],
    )
    dto_reg = replay_svc.run_replay(r_reg.id)
    assert dto_reg.replay_status == "TOOL_ERROR"
    assert replay_svc.last_replay_outcome["outcome_category"] == "UNSUPPORTED_DATASET"

    # 2. Missing dataset (network_connection -> devicenetworkevents.jsonl missing) -> TOOL_ERROR / MISSING_DATASET
    r_net = _create_rule_with_spec(
        isolated_session,
        logical_rule_id="LR-CUSTOM-NET-01",
        title="Custom Network Rule",
        category="network_connection",
        required_fields=["DestinationIp"],
        selection_conditions=[{"selection_id": "sel_1", "field": "DestinationIp", "operator": "equals", "value": "198.51.100.1"}],
    )
    dto_net = replay_svc.run_replay(r_net.id)
    assert dto_net.replay_status == "TOOL_ERROR"
    assert replay_svc.last_replay_outcome["outcome_category"] == "MISSING_DATASET"

    # 3. Invalid operator -> TOOL_ERROR / EXECUTION_FAILURE (no silent EQUALS coercion)
    r_bad_op = _create_rule_with_spec(
        isolated_session,
        logical_rule_id="LR-CUSTOM-BADOP-01",
        title="Invalid Operator Rule",
        category="process_creation",
        required_fields=["CommandLine"],
        selection_conditions=[{"selection_id": "sel_1", "field": "CommandLine", "operator": "exists", "value": "true"}],
    )
    dto_bad_op = replay_svc.run_replay(r_bad_op.id)
    assert dto_bad_op.replay_status == "TOOL_ERROR"
    assert replay_svc.last_replay_outcome["outcome_category"] == "EXECUTION_FAILURE"

    # 4. Total normalization failure -> TOOL_ERROR / NORMALIZATION_FAILURE (e.g. file_event requiring unsupported CreationUtcTime)
    r_norm_fail = _create_rule_with_spec(
        isolated_session,
        logical_rule_id="LR-CUSTOM-FILE-NORMFAIL",
        title="CreationUtcTime File Rule",
        category="file_event",
        required_fields=["CreationUtcTime"],
        selection_conditions=[{"selection_id": "sel_1", "field": "CreationUtcTime", "operator": "contains", "value": "2026"}],
    )
    dto_nf = replay_svc.run_replay(r_norm_fail.id)
    assert dto_nf.replay_status == "TOOL_ERROR"
    assert replay_svc.last_replay_outcome["outcome_category"] == "NORMALIZATION_FAILURE"

    # 5. Substring/title case hijacking blocked: logical_rule_id containing case_01_powershell_encoded uses its OWN spec, not disk case!
    r_hijack = _create_rule_with_spec(
        isolated_session,
        logical_rule_id="LR-CUSTOM-case_01_powershell_encoded-CLONE",
        title="Case 01 Clone",
        category="file_event",
        required_fields=["TargetFilename"],
        selection_conditions=[{"selection_id": "sel_1", "field": "TargetFilename", "operator": "contains", "value": "nonexistent_zzz_999.dll"}],
    )
    dto_hj = replay_svc.run_replay(r_hijack.id)
    assert dto_hj.telemetry_source == "devicefileevents.jsonl"
    assert dto_hj.replay_status == "NO_MATCH"
    assert dto_hj.events_evaluated > 0
    assert replay_svc.last_replay_outcome["outcome_category"] == "NO_MATCH"

    # 6. EvaluationWorkflowService preserves GROUND_TRUTH_UNAVAILABLE and null metrics for custom rules
    eval_dto = EvaluationWorkflowService(isolated_session, repo_root=REPO_ROOT).run_evaluation(r_hijack.id)
    assert eval_dto.evaluation_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.precision is None
    assert eval_dto.recall is None
    assert eval_dto.f1_score is None
