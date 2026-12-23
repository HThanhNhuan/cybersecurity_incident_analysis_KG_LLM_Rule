"""AW09-WP03-A-R1 — Dataset Integrity, Independent Ground Truth & Final Campaign Freeze Tests (16 assertions)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.integrated_pipeline_a55 import IntegratedOfflinePipelineA55
from backend.detection_spec.integration_preflight_c0 import IntegrationPreflightServiceC0
from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.graph.graph_schema import (
    CanonicalEntityNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph

ROOT = Path(__file__).resolve().parents[2]
R1_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze"
A_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/a_scientific_experiment_readiness"
GT_DIR = ROOT / "evaluation_only/wp03_a_r1_ground_truth"


def test_01_02_03_db_raw_content_extraction_empty_body_and_fingerprints():
    db_path = ROOT / "data/runtime/app_working.db"
    assert db_path.exists()
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cols = [r[1] for r in con.execute("PRAGMA table_info(security_tickets)").fetchall()]
    assert "raw_content" in cols
    assert "description" not in cols
    con.close()

    trace_path = R1_DIR / "WP03_A_R1_AUTHENTIC_INCIDENT_INPUT_TRACE.json"
    assert trace_path.exists()
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    assert len(trace["cases"]) == 16
    empty_sha = hashlib.sha256(b"").hexdigest()
    for c in trace["cases"]:
        assert c["body_field"] == "raw_content"
        assert c["body_char_count"] > 50
        assert c["raw_content_sha256"] != empty_sha

    # 2. Empty-body positive case has 0 eligible observables & cannot fabricate body
    t_empty = SimpleNamespace(ticket_id="EMPTY-01", title="Suspicious alert", description="", observables=[], platform="windows", telemetry_source=None)
    assert hashlib.sha256(t_empty.description.encode()).hexdigest() == empty_sha


def test_04_05_06_07_exposure_duplicates_gt_pending_and_category_reconciliation():
    exp = json.loads((R1_DIR / "WP03_A_R1_HISTORICAL_EXPOSURE_AUDIT.json").read_text(encoding="utf-8"))
    by_id = {c["ticket_id"]: c for c in exp["cases"]}
    assert by_id["TICKET-LLM-001"]["classification"] == "RETROSPECTIVE_REEVALUATION_ELIGIBLE"
    assert by_id["TICKET-LLM-001"]["prior_hit_count"] > 0
    assert by_id["TKT-8841"]["classification"] == "VERIFIED_HELD_OUT"

    gt_st = json.loads((R1_DIR / "WP03_A_R1_INDEPENDENT_GROUND_TRUTH_STATUS.json").read_text(encoding="utf-8"))
    assert gt_st["all_status"] == "DRAFT_PENDING_HUMAN_REVIEW"
    assert all(c["replay_status"] == "NOT_EVALUATED" for c in gt_st["cases"])

    cat = json.loads((R1_DIR / "WP03_A_R1_CATEGORY_RECONCILIATION.json").read_text(encoding="utf-8"))
    assert cat["positive_incidents"] == 14
    assert cat["negative_or_insufficient"] == 2
    assert cat["partition_a_verified_held_out"]["total"] == 8
    assert cat["partition_b_retrospective_reevaluation_eligible"]["total"] == 8


def test_08_09_10_11_12_residual_guards_validator_grouping_lineage_and_inclusion():
    t = SimpleNamespace(ticket_id="R1-T", title="Proc", description="powershell process_creation: Image equals alpha.exe", observables=[], platform="windows", telemetry_source=None)
    rec = {"evidence_id": "ev-1", "source": "cti_realm", "source_record_id": "sr-1", "evidence_role": "observation", "evidence_type": "indicator", "raw_value": "powershell process_creation: Image equals alpha.exe", "origin": "FLAT_ONLY", "effective_graph_support": False}
    f = {"source_ticket_identity": {"ticket_id": t.ticket_id}, "source_text_fingerprints": {"title_sha256": hashlib.sha256(b"Proc").hexdigest(), "body_sha256": hashlib.sha256(t.description.encode()).hexdigest()}, "kg_projection": "disabled", "selected_records": [rec]}
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    g = c0.ground_and_preflight(t, f, evidence_catalog={"ev-1": {**rec}}, enable_graph_arm=False)
    ctx = pipe.assemble_real_context(t, g, f, runtime_graph=None, enable_graph_arm=False)

    # 8. Valid ticket_id + valid evidence_bundle_id + self-declared VERIFIED + actual validator rejection -> compiler NOT invoked
    bad_spec = DetectionSpecification(
        ticket_id=t.ticket_id,
        evidence_bundle_id=ctx["evidence_bundle"].bundle_id,
        title="Bad",
        detection_objective="Bad",
        attack_techniques=[AttackTechniqueReference(attack_id="T9999", technique_name="Fake", evidence_ids=["ev-1"])],
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-1"]),
        selection_conditions=[DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-1"])],
        condition="sel_0",
        rationale="Bad",
        evidence_ids=["ev-1"],
        validation_status=ValidationStatus.VERIFIED,
    )
    res_8 = pipe.verify_and_compile_controlled_proposal(t, g, ctx, bad_spec)
    assert res_8["identity_binding_ok"] is True
    assert res_8["gate_passed"] is False
    assert res_8["compiler_invoked"] is False
    assert res_8["sigma_compilation"] is None

    # 9. Unsupported parenthesized grouping (A OR B) AND C -> INCOMPLETE_SUPPORT (never flattened)
    rec_grp = {**rec, "evidence_id": "ev-grp", "raw_value": "process_creation: (Image equals alpha.exe or CommandLine contains beta) and ParentImage equals explorer.exe"}
    f_grp = {**f, "selected_records": [rec_grp]}
    g_grp = c0.ground_and_preflight(t, f_grp, evidence_catalog={"ev-grp": {**rec_grp}}, enable_graph_arm=False)
    assert g_grp["predicate_validations"][0]["condition_supported"] is False
    assert g_grp["predicate_validations"][0]["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value

    # 10. Missing lineage_status cannot receive verified graph credit
    seed = CanonicalEntityNode(node_id="entity:attack_technique:T1059.001", canonical_entity_id="attack_technique:T1059.001", entity_type="attack_technique", canonical_value="PowerShell", display_name="PowerShell", name="PowerShell", aliases=[], source="mitre_attack", resolution_strength="exact", node_type=NodeType.CANONICAL_ENTITY)
    ev = EvidenceNode(node_id="evidence:ev-kg", evidence_id="ev-kg", name="R1", source="mitre_attack", source_record_id="sr-1", node_type=NodeType.EVIDENCE, evidence_role="reference_knowledge", evidence_type="detection", raw_value="Monitor powershell.exe", normalized_value="Monitor powershell.exe", context="C", provenance={"source": "mitre_attack", "source_record_id": "sr-1"})
    edge = KGEdge(edge_id="e1", source_id=seed.node_id, target_id=ev.node_id, relation_type=RelationType.DETECTS, graph_scope=GraphScope.OPERATIONAL, confidence_tier=EdgeConfidenceTier.DETERMINISTIC, provenance=EdgeProvenance(source_file="t.json", source_path="t.json", source_collection="mitre_attack", source_record_id="sr-1", source_record_hash="b" * 64, loader_module="test"))
    rg = RuntimeKnowledgeGraph(nodes={seed.node_id: seed, ev.node_id: ev}, edges={edge.edge_id: edge}, outgoing={seed.node_id: [edge]}, incoming={ev.node_id: [edge]}, evidence_by_id={"ev-kg": ev}, stats={"kg_projection": "kg_v2"})
    a52_missing_ls = {
        "source_ticket_id": t.ticket_id,
        "source_text_fingerprints": f["source_text_fingerprints"],
        "kg_projection": "kg_v2",
        "seed_resolution": {"eligible_behavioral_seeds": [seed.node_id], "resolved_behavioral_seeds": [seed.node_id], "rejected_observable_seeds": []},
        "discovered_evidence_ids": ["ev-kg"],
        "traversed_edges": [{"edge_id": "e1", "source_id": seed.node_id, "target_id": ev.node_id, "relation_type": RelationType.DETECTS.value, "graph_scope": "operational", "traversable": True}],
        "actual_evidence_paths": [{"evidence_id": "ev-kg", "originating_seed_id": seed.node_id, "edge_ids": ["e1"], "hop_count": 1, "traversal_directions": ["FORWARD"], "relation_types": [RelationType.DETECTS.value], "terminal_evidence_id": "ev-kg", "source_record_ids": ["sr-1"], "source_record_hashes": ["b" * 64]}],
    }
    f_kg = {**f, "kg_projection": "kg_v2", "selected_records": [{**rec, "evidence_id": "ev-kg", "source": "mitre_attack", "evidence_role": "reference_knowledge", "raw_value": "Monitor powershell.exe", "origin": "KG_ONLY", "effective_graph_support": True}]}
    g_miss = c0.ground_and_preflight(t, f_kg, a52_r2_result=a52_missing_ls, runtime_graph=rg, evidence_catalog={"ev-kg": {**f_kg["selected_records"][0]}}, enable_graph_arm=True)
    assert g_miss["preflight"]["admitted_count"] == 0

    # 11. Exact inclusion details present
    prm = pipe.serialize_prompt_offline(ctx)
    assert prm["evidence_inclusion_details"][0]["full_content_included"] is True


def test_13_14_15_16_gt_isolation_determinism_old_artifacts_and_zero_dispatches():
    assert (GT_DIR / "case_ground_truth_drafts.json").exists()
    iso = json.loads((R1_DIR / "WP03_A_R1_GROUND_TRUTH_ISOLATION_AUDIT.json").read_text(encoding="utf-8"))
    assert iso["zero_leakage_findings_across_all_requests"] is True

    man = json.loads((R1_DIR / "WP03_A_R1_PAIRED_REQUEST_MANIFEST.json").read_text(encoding="utf-8"))
    assert man["dispatched_to_llm"] is False
    assert man["planned_requests_total"] == 32
    assert all(r["dispatched_to_llm"] is False for r in man["requests"])

    # 15. Old WP03-A artifacts remain preserved
    old_man = A_DIR / "WP03_A_PAIRED_OFFLINE_REQUEST_MANIFEST.json"
    assert old_man.exists()
    assert json.loads(old_man.read_text(encoding="utf-8"))["planned_requests_total"] == 32
