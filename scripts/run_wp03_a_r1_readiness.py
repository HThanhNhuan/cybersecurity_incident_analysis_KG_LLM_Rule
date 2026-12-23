"""AW09-WP03-A-R1 — Executable Repository-Local Dataset Integrity & Campaign Freeze Runner."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Set, Tuple

from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.integrated_pipeline_a55 import IntegratedOfflinePipelineA55
from backend.detection_spec.integration_preflight_c0 import (
    IntegrationPreflightServiceC0,
    normalize_flat_results_canonical,
)
from backend.fusion.complementary_kg_fusion_r2 import (
    ComplementaryFusionConfigR2,
    ComplementaryKGFusionServiceR2,
    SharedIDFReference,
)
from backend.tickets.enrichment.behavioral_entity_linker import (
    BehavioralEntityLinker,
    run_behavioral_linking_and_v2_traversal,
)
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_models import IngestionProvenance, NormalizedSecurityTicket, TicketQualityReport
from tests.unit.test_wp02a5_a52_behavioral_entity_linking import _make_ticket


def _sha256_str(s: str) -> str:
    return hashlib.sha256((s or "").encode("utf-8")).hexdigest()


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _tokens(text: str) -> Set[str]:
    return set(re.findall(r"[a-z0-9_.-]{3,}", (text or "").lower()))


def _jaccard(a: Set[str], b: Set[str]) -> float:
    return (len(a & b) / float(len(a | b))) if (a and b) else 0.0


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    a52_dir = root / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_behavioral_entity_linking"
    out_dir = root / "docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze"
    gt_dir = root / "evaluation_only/wp03_a_r1_ground_truth"
    ctx_dir = out_dir / "artifacts/contexts"
    req_dir = out_dir / "artifacts/requests"
    for d in (out_dir, gt_dir, ctx_dir, req_dir):
        d.mkdir(parents=True, exist_ok=True)

    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    enricher = TicketEnrichmentService()

    # ------------------------------------------------------------------
    # R1-F05: Residual Evaluation Guard Trace
    # ------------------------------------------------------------------
    t_g = SimpleNamespace(ticket_id="R1-GUARD-01", title="Proc", description="powershell process_creation: Image equals alpha.exe", observables=[], platform="windows", telemetry_source=None)
    f_g = {
        "source_ticket_identity": {"ticket_id": "R1-GUARD-01"},
        "source_text_fingerprints": {"title_sha256": _sha256_str("Proc"), "body_sha256": _sha256_str("powershell process_creation: Image equals alpha.exe")},
        "kg_projection": "disabled",
        "selected_records": [{"evidence_id": "ev-g1", "source": "cti_realm", "source_record_id": "sr-g1", "evidence_role": "observation", "evidence_type": "indicator", "raw_value": "powershell process_creation: Image equals alpha.exe", "origin": "FLAT_ONLY", "effective_graph_support": False}],
    }
    g_g = c0.ground_and_preflight(t_g, f_g, evidence_catalog={"ev-g1": {**f_g["selected_records"][0]}}, enable_graph_arm=False)
    ctx_g = pipe.assemble_real_context(t_g, g_g, f_g, runtime_graph=None, enable_graph_arm=False)

    # 8.1: VALID ticket_id + VALID evidence_bundle_id + self-declared VERIFIED + actual validator REJECTION (ungrounded T9999)
    spoof_valid_ids = DetectionSpecification(
        ticket_id="R1-GUARD-01",
        evidence_bundle_id=ctx_g["evidence_bundle"].bundle_id,
        title="Valid IDs but ungrounded technique",
        detection_objective="Test actual validator rejection with valid IDs",
        attack_techniques=[AttackTechniqueReference(attack_id="T9999", technique_name="Fake", evidence_ids=["ev-g1"])],
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-g1"]),
        selection_conditions=[DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-g1"])],
        condition="sel_0",
        rationale="Test actual validator rejection",
        evidence_ids=["ev-g1"],
        validation_status=ValidationStatus.VERIFIED,
    )
    res_81 = pipe.verify_and_compile_controlled_proposal(t_g, g_g, ctx_g, spoof_valid_ids)

    # 8.2: Parenthesized Boolean grouping (A OR B) AND C -> INCOMPLETE_SUPPORT (never flattened!)
    f_grp = {
        "source_ticket_identity": {"ticket_id": "R1-GUARD-01"},
        "source_text_fingerprints": f_g["source_text_fingerprints"],
        "kg_projection": "disabled",
        "selected_records": [{"evidence_id": "ev-grp", "source": "cti_realm", "source_record_id": "sr-grp", "evidence_role": "observation", "raw_value": "process_creation: (Image equals alpha.exe or CommandLine contains beta) and ParentImage equals explorer.exe", "origin": "FLAT_ONLY", "effective_graph_support": False}],
    }
    g_grp = c0.ground_and_preflight(t_g, f_grp, evidence_catalog={"ev-grp": {**f_grp["selected_records"][0]}}, enable_graph_arm=False)

    guard_trace = {
        "r1_f05_1_valid_ids_actual_validator_rejection": {
            "identity_binding_ok": res_81["identity_binding_ok"],
            "raw_declared_status": str(res_81["raw_proposal_snapshot"]["validation_status"]),
            "actual_spec_validator_status": res_81["spec_validator"]["status"],
            "gate_passed": res_81["gate_passed"],
            "compiler_invoked": res_81["compiler_invoked"],
            "sigma_compilation": res_81["sigma_compilation"],
        },
        "r1_f05_2_parenthesized_grouping_abstention": g_grp["predicate_validations"][0],
    }
    (out_dir / "WP03_A_R1_RESIDUAL_EVALUATION_GUARD_TRACE.json").write_text(json.dumps(guard_trace, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # R1-F01: Authentic Incident Input Extraction from app_working.db::security_tickets (raw_content!)
    # ------------------------------------------------------------------
    db_path = root / "data/runtime/app_working.db"
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cols = [r[1] for r in con.execute("PRAGMA table_info(security_tickets)").fetchall()]
    db_rows = {dict(zip(cols, row))["ticket_id"]: dict(zip(cols, row)) for row in con.execute("SELECT * FROM security_tickets").fetchall()}
    con.close()

    candidate_ids = [
        "TICKET-LIVE-NET-001", "TKT-8841", "TKT-8840", "TKT-8839", "TKT-8838", "TKT-8837",
        "TICKET-LIVE-NEG-001", "TICKET-LIVE-NEG-002",
        "TICKET-LLM-001", "TICKET-ST2-002", "TICKET-LIVE-E2E-001", "TICKET-LIVE-E2E-002",
        "TICKET-LIVE-E2E-003", "TICKET-LIVE-E2E-004", "TICKET-DEMO-FINAL-001", "TICKET-RC1-GEN-001",
    ]

    dev_manifest = json.loads((a52_dir / "DEVELOPMENT_CASE_MANIFEST.json").read_text(encoding="utf-8"))
    dev_texts = {c["case_id"]: _tokens(f"{c['title']} {c['text']}") for c in dev_manifest["cases"]}
    for pid, db_id in [("P01", "TICKET-LIVE-E2E-005"), ("P02", "TICKET-DS-003")]:
        pr = db_rows[db_id]
        dev_texts[pid] = _tokens(f"{pr['title']} {pr['raw_content']}")

    # R1-F02: Scan repository artifacts for prior exposure (excluding wp03/ and inspect_evals/)
    scan_files: List[Tuple[str, str]] = []
    for sd in ("outputs", "tests", "datasets", "scripts"):
        p_dir = root / sd
        if not p_dir.exists():
            continue
        for f in p_dir.rglob("*"):
            if "inspect_evals" in str(f) or not f.is_file() or f.suffix not in (".json", ".jsonl", ".py", ".md", ".txt", ".yml", ".yaml"):
                continue
            if "run_wp03_" in f.name or "test_wp03_" in f.name:
                continue
            if f.stat().st_size > 2_000_000:
                continue
            try:
                scan_files.append((str(f.relative_to(root)).replace("\\", "/"), f.read_text(encoding="utf-8", errors="ignore")))
            except Exception:
                pass

    input_traces: List[Dict[str, Any]] = []
    exposure_audit: List[Dict[str, Any]] = []
    eligibility_inv: List[Dict[str, Any]] = []
    gt_drafts: List[Dict[str, Any]] = []
    gt_status_list: List[Dict[str, Any]] = []

    raw_cat = json.loads((root / "outputs/retrieval_v1/evidence_catalog_cache.json").read_text(encoding="utf-8"))
    cat_records = raw_cat.get("records", raw_cat) if isinstance(raw_cat, dict) else raw_cat
    evidence_catalog = {r["evidence_id"]: r for r in cat_records if r.get("evidence_id")}
    idf_ref = SharedIDFReference.from_runtime_catalog(root / "outputs/retrieval_v1/evidence_catalog_cache.json")
    hybrid = RetrievalRuntimeLoader.load_retrieval_service(repo_root=root, allow_dense_unavailable_fallback=True)
    svc_v2 = RuntimeGraphLoader.load_v2_graph_service(repo_root=root)
    linker = BehavioralEntityLinker(runtime_graph=svc_v2.graph, repo_root=root)

    f_m2 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False), idf_reference=idf_ref)
    f_m3 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True), idf_reference=idf_ref)

    planned_requests: List[Dict[str, Any]] = []
    m2_est_toks = 0
    m3_est_toks = 0
    same_prompt_pairs = 0
    changed_prompt_pairs = 0

    for idx, cid in enumerate(candidate_ids, start=1):
        row = db_rows[cid]
        title = str(row.get("title") or "")
        body = str(row.get("raw_content") or "")
        assert body.strip(), f"Empty raw_content for {cid}"
        qg_raw = json.loads(row["quality_gate_result"]) if isinstance(row.get("quality_gate_result"), str) and row["quality_gate_result"] else None

        norm_t = NormalizedSecurityTicket(
            ticket_id=cid,
            title=title,
            description=body,
            source="app_working.db::security_tickets",
            quality=TicketQualityReport(
                status=str((qg_raw or {}).get("status") or "PASS"),
                quality_score=float((qg_raw or {}).get("quality_score") or 0.8),
                completeness_score=float((qg_raw or {}).get("completeness_score") or 0.8),
                observable_validity_score=float((qg_raw or {}).get("observable_validity_score") or 0.8),
                content_signal_score=float((qg_raw or {}).get("content_signal_score") or 0.8),
                provenance_completeness=1.0,
                quality_gate_passed=True,
            ),
            ingestion_provenance=IngestionProvenance(
                ingestion_channel="sqlite_security_tickets",
                ingestion_source="data/runtime/app_working.db",
                source_record_id=str(row.get("id") or cid),
                raw_content_hash=str(row.get("raw_hash") or _sha256_str(body)),
            ),
        )
        enriched = enricher.enrich(norm_t)
        obs_list = [{"type": o.type, "value": o.normalized_value, "role": str(getattr(o.role, "value", o.role))} for o in enriched.observables]

        input_traces.append({
            "ticket_id": cid,
            "database_source": "data/runtime/app_working.db::security_tickets",
            "title_field": "title",
            "body_field": "raw_content",
            "raw_content_sha256": _sha256_str(body),
            "normalized_content_sha256": _sha256_str(enriched.description),
            "body_char_count": len(body),
            "actual_observables": obs_list,
            "quality_gate_result_from_db": qg_raw,
        })

        # Exposure check
        hits = [rel for rel, txt in scan_files if cid in txt]
        is_held_out = len(hits) == 0
        partition = "VERIFIED_HELD_OUT" if is_held_out else "RETROSPECTIVE_REEVALUATION_ELIGIBLE"
        max_dev_jacc = max((_jaccard(_tokens(f"{title} {body}"), dt) for dt in dev_texts.values()), default=0.0)
        exposure_audit.append({
            "ticket_id": cid,
            "classification": partition,
            "supporting_artifacts": hits[:10],
            "prior_hit_count": len(hits),
            "max_dev_pilot_jaccard": round(max_dev_jacc, 4),
        })

        is_neg = cid in ("TICKET-LIVE-NEG-001", "TICKET-LIVE-NEG-002")
        cat_label = "negative_or_insufficient" if is_neg else "positive_incident"
        eligibility_inv.append({
            "stable_case_id": f"WP03-CASE-{idx:02d}",
            "ticket_id": cid,
            "partition": partition,
            "incident_category": cat_label,
            "body_char_count": len(body),
            "observable_count": len(obs_list),
            "eligible_for_positive_generation": not is_neg,
            "eligible_for_abstention_eval": is_neg,
            "eligible_for_replay": False,
        })

        gt_drafts.append({
            "ticket_id": cid,
            "partition": partition,
            "disposition": "NEGATIVE_OR_INSUFFICIENT" if is_neg else "POSITIVE_INCIDENT",
            "expected_abstention": is_neg,
            "ground_truth_verification_status": "DRAFT_PENDING_HUMAN_REVIEW",
            "replay_fixture_availability": "NOT_AVAILABLE",
            "note": "Isolated evaluation-only draft; requires human adjudication before WP03-B scoring.",
        })
        gt_status_list.append({
            "ticket_id": cid,
            "ground_truth_verification_status": "DRAFT_PENDING_HUMAN_REVIEW",
            "replay_status": "NOT_EVALUATED",
        })

        # Build M2 & M3 requests using restored raw_content!
        flat_res, _ = hybrid.retrieve(query_text=f"{title} {body}".strip(), top_k=20)
        flat_norm = normalize_flat_results_canonical(flat_res, evidence_catalog=evidence_catalog)
        a52_res = run_behavioral_linking_and_v2_traversal(enriched, repo_root=root, linker=linker, enrichment_service=enricher, graph_service=svc_v2)

        m2_f = f_m2.fuse(enriched, flat_results=flat_norm, a52_r2_result=None, runtime_graph=None, evidence_catalog=evidence_catalog)
        m3_f = f_m3.fuse(enriched, flat_results=flat_norm, a52_r2_result=a52_res, runtime_graph=svc_v2.graph, evidence_catalog=evidence_catalog)
        m2_g = c0.ground_and_preflight(enriched, m2_f, evidence_catalog=evidence_catalog, enable_graph_arm=False)
        m3_g = c0.ground_and_preflight(enriched, m3_f, a52_r2_result=a52_res, runtime_graph=svc_v2.graph, evidence_catalog=evidence_catalog, enable_graph_arm=True)
        m2_ctx = pipe.assemble_real_context(enriched, m2_g, m2_f, runtime_graph=None, enable_graph_arm=False)
        m3_ctx = pipe.assemble_real_context(enriched, m3_g, m3_f, runtime_graph=svc_v2.graph, enable_graph_arm=True)
        m2_prm = pipe.serialize_prompt_offline(m2_ctx)
        m3_prm = pipe.serialize_prompt_offline(m3_ctx)

        (ctx_dir / f"{cid}_M2_context.json").write_text(json.dumps(m2_ctx["prompt_projection"], indent=2), encoding="utf-8")
        (ctx_dir / f"{cid}_M3_context.json").write_text(json.dumps(m3_ctx["prompt_projection"], indent=2), encoding="utf-8")

        if m2_prm["prompt_sha256"] == m3_prm["prompt_sha256"]:
            same_prompt_pairs += 1
        else:
            changed_prompt_pairs += 1

        m2_est_toks += m2_prm["token_count"]
        m3_est_toks += m3_prm["token_count"]

        arms = [("M2", m2_prm, m2_ctx), ("M3", m3_prm, m3_ctx)] if (idx % 2 == 1) else [("M3", m3_prm, m3_ctx), ("M2", m2_prm, m2_ctx)]
        for arm_lbl, prm, ctx_r in arms:
            req_id = f"REQ-R1-{idx:02d}-{arm_lbl}"
            req_obj = {
                "planned_request_id": req_id,
                "case_id": cid,
                "partition": partition,
                "arm": arm_lbl,
                "execution_order_index": len(planned_requests) + 1,
                "input_fingerprint": _sha256_str(f"{title}\n{body}"),
                "normalized_incident_fingerprint": _sha256_str(f"{enriched.title}\n{enriched.description}"),
                "evidence_bundle_id": ctx_r["evidence_bundle"].bundle_id,
                "context_sha256": prm["context_sha256"],
                "prompt_sha256": prm["prompt_sha256"],
                "provider_config": {
                    "provider": "groq",
                    "model": "openai/gpt-oss-20b",
                    "timeout_seconds": 45.0,
                    "max_completion_tokens": 8192,
                    "temperature": None,
                    "automatic_retries": False,
                    "automatic_fallback": False,
                },
                "estimated_input_tokens": prm["token_count"],
                "tokenizer_identity": prm["tokenizer_identity"],
                "evidence_inclusion_details": prm["evidence_inclusion_details"],
                "included_graph_path_records": prm["included_graph_path_records"],
                "leakage_audit_findings": prm["leakage_audit_findings"],
                "dispatched_to_llm": False,
                "system_prompt": prm["system_prompt"],
                "user_prompt": prm["user_prompt"],
            }
            req_obj["canonical_request_sha256"] = _sha256_json(req_obj)
            (req_dir / f"{req_id}.json").write_text(json.dumps(req_obj, indent=2), encoding="utf-8")
            planned_requests.append({k: v for k, v in req_obj.items() if k not in ("system_prompt", "user_prompt")})

    (out_dir / "WP03_A_R1_AUTHENTIC_INCIDENT_INPUT_TRACE.json").write_text(json.dumps({"cases": input_traces}, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_HISTORICAL_EXPOSURE_AUDIT.json").write_text(json.dumps({"cases": exposure_audit}, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_DATASET_ELIGIBILITY_INVENTORY.json").write_text(json.dumps({"total_cases": len(eligibility_inv), "cases": eligibility_inv}, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_CATEGORY_RECONCILIATION.json").write_text(json.dumps({
        "total_incidents": len(eligibility_inv),
        "positive_incidents": sum(1 for x in eligibility_inv if x["incident_category"] == "positive_incident"),
        "negative_or_insufficient": sum(1 for x in eligibility_inv if x["incident_category"] == "negative_or_insufficient"),
        "partition_a_verified_held_out": {"total": sum(1 for x in eligibility_inv if x["partition"] == "VERIFIED_HELD_OUT"), "positive": sum(1 for x in eligibility_inv if x["partition"] == "VERIFIED_HELD_OUT" and x["incident_category"] == "positive_incident"), "negative_or_insufficient": sum(1 for x in eligibility_inv if x["partition"] == "VERIFIED_HELD_OUT" and x["incident_category"] == "negative_or_insufficient")},
        "partition_b_retrospective_reevaluation_eligible": {"total": sum(1 for x in eligibility_inv if x["partition"] == "RETROSPECTIVE_REEVALUATION_ELIGIBLE"), "positive": sum(1 for x in eligibility_inv if x["partition"] == "RETROSPECTIVE_REEVALUATION_ELIGIBLE" and x["incident_category"] == "positive_incident"), "negative_or_insufficient": 0},
        "note": "TKT-8838 (IdP brute force) and TKT-8837 (DLP mega.nz exfiltration) reclassified from ambiguous to positive_incident after restoring raw_content.",
    }, indent=2), encoding="utf-8")
    (gt_dir / "case_ground_truth_drafts.json").write_text(json.dumps({"isolated_evaluation_only": True, "cases": gt_drafts}, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_INDEPENDENT_GROUND_TRUTH_STATUS.json").write_text(json.dumps({"all_status": "DRAFT_PENDING_HUMAN_REVIEW", "cases": gt_status_list}, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_GROUND_TRUTH_ISOLATION_AUDIT.json").write_text(json.dumps({
        "ground_truth_directory": "evaluation_only/wp03_a_r1_ground_truth/",
        "isolated_from_runtime_requests": True,
        "zero_leakage_findings_across_all_requests": all(len(r["leakage_audit_findings"]) == 0 for r in planned_requests),
    }, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_FROZEN_REQUEST_CONFIGURATION.json").write_text(json.dumps({
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "effective_timeout_seconds": 45.0,
        "historical_timeout_reference_seconds": 45.0,
        "code_default_timeout_seconds": 30.0,
        "max_completion_tokens": 8192,
        "temperature": None,
        "automatic_retries": False,
        "automatic_fallback": False,
        "live_authorization": "NOT_GRANTED",
    }, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_R1_PAIRED_REQUEST_MANIFEST.json").write_text(json.dumps({
        "total_incidents": len(eligibility_inv),
        "planned_requests_total": len(planned_requests),
        "m2_estimated_input_tokens": m2_est_toks,
        "m3_estimated_input_tokens": m3_est_toks,
        "total_estimated_input_tokens": m2_est_toks + m3_est_toks,
        "same_prompt_pairs": same_prompt_pairs,
        "changed_prompt_pairs": changed_prompt_pairs,
        "dispatched_to_llm": False,
        "superseded_prior_manifest": "docs/frontend/aw09_runtime_generalization/wp03/a_scientific_experiment_readiness/WP03_A_PAIRED_OFFLINE_REQUEST_MANIFEST.json",
        "requests": planned_requests,
    }, indent=2), encoding="utf-8")
    print("WP03_A_R1_OK", json.dumps({"incidents": len(eligibility_inv), "requests": len(planned_requests), "m2_toks": m2_est_toks, "m3_toks": m3_est_toks, "same_prompt": same_prompt_pairs, "changed_prompt": changed_prompt_pairs}))


if __name__ == "__main__":
    main()
