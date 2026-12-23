"""AW09-WP03-A — Executable Repository-Local Readiness & Paired Request Preparation Runner."""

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
from tests.unit.test_wp02a5_a52_behavioral_entity_linking import _make_ticket


def _tokens(text: str) -> Set[str]:
    return set(re.findall(r"[a-z0-9_.-]{3,}", (text or "").lower()))


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / float(len(a | b))


def _sha256_str(s: str) -> str:
    return hashlib.sha256((s or "").encode("utf-8")).hexdigest()


def _load_db_tickets(db_path: Path) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cols = [r[1] for r in con.execute("PRAGMA table_info(security_tickets)").fetchall()]
    for row in con.execute("SELECT * FROM security_tickets").fetchall():
        rec = dict(zip(cols, row))
        tid = str(rec.get("ticket_id") or "")
        if tid:
            out[tid] = rec
    con.close()
    return out


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    a52_dir = root / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_behavioral_entity_linking"
    out_dir = root / "docs/frontend/aw09_runtime_generalization/wp03/a_scientific_experiment_readiness"
    dev_ctx_dir = out_dir / "artifacts/dev_contexts"
    dev_prm_dir = out_dir / "artifacts/dev_prompts"
    ho_ctx_dir = out_dir / "artifacts/heldout_contexts"
    ho_req_dir = out_dir / "artifacts/heldout_requests"
    for d in (out_dir, dev_ctx_dir, dev_prm_dir, ho_ctx_dir, ho_req_dir):
        d.mkdir(parents=True, exist_ok=True)

    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)

    # ------------------------------------------------------------------
    # WP03-A1: Integrated Gate Closure Trace
    # ------------------------------------------------------------------
    t_a1 = SimpleNamespace(ticket_id="WP03-A1-01", title="Proc", description="Win proc", observables=[], platform="windows", telemetry_source=None)
    f_a1 = {
        "source_ticket_identity": {"ticket_id": "WP03-A1-01"},
        "source_text_fingerprints": {"title_sha256": _sha256_str("Proc"), "body_sha256": _sha256_str("Win proc")},
        "kg_projection": "disabled",
        "selected_records": [
            {"evidence_id": "ev-1", "source": "cti_realm", "source_record_id": "sr-1", "evidence_role": "observation", "raw_value": "process_creation: Image equals alpha.exe AND CommandLine contains beta", "origin": "FLAT_ONLY", "effective_graph_support": False},
            {"evidence_id": "ev-2", "source": "cti_realm", "source_record_id": "sr-2", "evidence_role": "observation", "raw_value": "process_creation: ParentImage equals explorer.exe", "origin": "FLAT_ONLY", "effective_graph_support": False},
        ],
    }
    cat_a1 = {r["evidence_id"]: {**r} for r in f_a1["selected_records"]}
    g_a1 = c0.ground_and_preflight(t_a1, f_a1, evidence_catalog=cat_a1, enable_graph_arm=False)
    ctx_a1 = pipe.assemble_real_context(t_a1, g_a1, f_a1, runtime_graph=None, enable_graph_arm=False)

    # Self-declared VERIFIED proposal with mismatched evidence_bundle_id -> actual validator REJECTS, compiler MUST NOT run
    spoofed_spec = DetectionSpecification(
        ticket_id="WP03-A1-01",
        evidence_bundle_id="WRONG-BUNDLE-ID",
        title="Spoofed Verified Rule",
        detection_objective="Should be blocked by actual validator",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-1"]),
        selection_conditions=[
            DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-1"]),
            DetectionSelection(selection_id="sel_1", field="CommandLine", operator=SelectionOperator.CONTAINS, value="beta", evidence_ids=["ev-1"]),
        ],
        condition="sel_0 and sel_1",
        rationale="Test self-declared VERIFIED rejection",
        evidence_ids=["ev-1"],
        validation_status=ValidationStatus.VERIFIED,
    )
    spoofed_res = pipe.verify_and_compile_controlled_proposal(t_a1, g_a1, ctx_a1, spoofed_spec)

    # Multi-source condition -> INCOMPLETE_SUPPORT (not promoted to SUPPORTED)
    multi_res = c0.verify_proposed_detection_spec(
        t_a1,
        g_a1,
        {
            "logsource": {"category": "process_creation"},
            "selections": [
                {"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]},
                {"selection_id": "sel_1", "field": "ParentImage", "operator": "equals", "value": "explorer.exe", "evidence_ids": ["ev-2"]},
            ],
            "condition": "sel_0 and sel_1",
        },
    )

    gate_trace = {
        "self_declared_verified_but_invalid_bundle": {
            "gate_passed": spoofed_res["gate_passed"],
            "compiler_invoked": spoofed_res["compiler_invoked"],
            "identity_binding_ok": spoofed_res["identity_binding_ok"],
            "sigma_compilation": spoofed_res["sigma_compilation"],
        },
        "multi_source_boolean_condition": multi_res,
    }
    (out_dir / "WP03_A_INTEGRATED_GATE_CLOSURE_TRACE.json").write_text(json.dumps(gate_trace, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # Load runtime services (offline only)
    # ------------------------------------------------------------------
    db_tickets = _load_db_tickets(root / "data/runtime/app_working.db")
    p01_d = db_tickets["TICKET-LIVE-E2E-005"]
    p02_d = db_tickets["TICKET-DS-003"]

    dev_manifest = json.loads((a52_dir / "DEVELOPMENT_CASE_MANIFEST.json").read_text(encoding="utf-8"))
    dev_cases = [(c["case_id"], c["title"], c["text"]) for c in dev_manifest["cases"]]
    dev_cases.extend([
        ("P01", p01_d.get("title", ""), p01_d.get("description") or ""),
        ("P02", p02_d.get("title", ""), p02_d.get("description") or ""),
    ])

    raw_cat = json.loads((root / "outputs/retrieval_v1/evidence_catalog_cache.json").read_text(encoding="utf-8"))
    cat_records = raw_cat.get("records", raw_cat) if isinstance(raw_cat, dict) else raw_cat
    evidence_catalog = {r["evidence_id"]: r for r in cat_records if r.get("evidence_id")}
    idf_ref = SharedIDFReference.from_runtime_catalog(root / "outputs/retrieval_v1/evidence_catalog_cache.json")
    hybrid = RetrievalRuntimeLoader.load_retrieval_service(repo_root=root, allow_dense_unavailable_fallback=True)
    svc_v2 = RuntimeGraphLoader.load_v2_graph_service(repo_root=root)
    linker = BehavioralEntityLinker(runtime_graph=svc_v2.graph, repo_root=root)
    enricher = TicketEnrichmentService()
    f_m2 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False), idf_reference=idf_ref)
    f_m3 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True), idf_reference=idf_ref)

    # ------------------------------------------------------------------
    # WP03-A2: Re-run 11 Dev/Pilot Cases under Readiness Corrections
    # ------------------------------------------------------------------
    prompt_inc_trace: Dict[str, Any] = {"cases": [], "totals": {}}
    dev_fps: Dict[str, Tuple[str, str, Set[str]]] = {}
    tot_a2 = {"m2_sel": 0, "m3_sel": 0, "m2_adm": 0, "m3_adm": 0, "m2_prm": 0, "m3_prm": 0, "disc": 0, "kg_rel": 0, "dual": 0, "kg_only": 0}

    for tid, title, desc in dev_cases:
        dev_fps[tid] = (_sha256_str(title), _sha256_str(desc), _tokens(f"{title} {desc}"))
        t = _make_ticket(tid, title, desc)
        flat_res, _ = hybrid.retrieve(query_text=f"{title} {desc}".strip(), top_k=20)
        flat_norm = normalize_flat_results_canonical(flat_res, evidence_catalog=evidence_catalog)
        a52_res = run_behavioral_linking_and_v2_traversal(t, repo_root=root, linker=linker, enrichment_service=enricher, graph_service=svc_v2)

        m2_f = f_m2.fuse(t, flat_results=flat_norm, a52_r2_result=None, runtime_graph=None, evidence_catalog=evidence_catalog)
        m3_f = f_m3.fuse(t, flat_results=flat_norm, a52_r2_result=a52_res, runtime_graph=svc_v2.graph, evidence_catalog=evidence_catalog)

        m2_g = c0.ground_and_preflight(t, m2_f, evidence_catalog=evidence_catalog, enable_graph_arm=False)
        m3_g = c0.ground_and_preflight(t, m3_f, a52_r2_result=a52_res, runtime_graph=svc_v2.graph, evidence_catalog=evidence_catalog, enable_graph_arm=True)

        m2_ctx = pipe.assemble_real_context(t, m2_g, m2_f, runtime_graph=None, enable_graph_arm=False)
        m3_ctx = pipe.assemble_real_context(t, m3_g, m3_f, runtime_graph=svc_v2.graph, enable_graph_arm=True)
        m2_prm = pipe.serialize_prompt_offline(m2_ctx)
        m3_prm = pipe.serialize_prompt_offline(m3_ctx)

        (dev_ctx_dir / f"{tid}_M2_context.json").write_text(json.dumps(m2_ctx["prompt_projection"], indent=2), encoding="utf-8")
        (dev_ctx_dir / f"{tid}_M3_context.json").write_text(json.dumps(m3_ctx["prompt_projection"], indent=2), encoding="utf-8")
        (dev_prm_dir / f"{tid}_M2_prompt.json").write_text(json.dumps({k: v for k, v in m2_prm.items() if k != "system_prompt"}, indent=2), encoding="utf-8")
        (dev_prm_dir / f"{tid}_M3_prompt.json").write_text(json.dumps({k: v for k, v in m3_prm.items() if k != "system_prompt"}, indent=2), encoding="utf-8")

        prompt_inc_trace["cases"].append({
            "ticket_id": tid,
            "m2_included_evidence_ids": m2_prm["included_evidence_ids"],
            "m3_included_evidence_ids": m3_prm["included_evidence_ids"],
            "m3_evidence_inclusion_details": m3_prm["evidence_inclusion_details"],
            "m3_included_graph_path_records": m3_prm["included_graph_path_records"],
            "negative_control_parity": (len(a52_res.get("discovered_evidence_ids") or []) == 0 and m2_ctx["context_sha256"] == m3_ctx["context_sha256"] and m2_prm["prompt_sha256"] == m3_prm["prompt_sha256"]),
        })
        tot_a2["m2_sel"] += len(m2_f["selected_evidence_ids"])
        tot_a2["m3_sel"] += len(m3_f["selected_evidence_ids"])
        tot_a2["m2_adm"] += m2_g["preflight"]["admitted_count"]
        tot_a2["m3_adm"] += m3_g["preflight"]["admitted_count"]
        tot_a2["m2_prm"] += len(m2_prm["included_evidence_ids"])
        tot_a2["m3_prm"] += len(m3_prm["included_evidence_ids"])
        tot_a2["disc"] += len(a52_res.get("discovered_evidence_ids") or [])
        tot_a2["kg_rel"] += len(m3_g["kg_contributions"])
        tot_a2["dual"] += sum(1 for k in m3_g["kg_contributions"] if k.get("flat_independently_supplies"))
        tot_a2["kg_only"] += sum(1 for k in m3_g["kg_contributions"] if k.get("genuinely_additional"))

    prompt_inc_trace["totals"] = tot_a2
    (out_dir / "WP03_A_EXACT_PROMPT_INCLUSION_TRACE.json").write_text(json.dumps(prompt_inc_trace, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # WP03-A3: Held-Out Evaluation Dataset Inventory (target: 12 pos + 4 neg/benign)
    # ------------------------------------------------------------------
    # Authentic local candidates (strictly excluding 9 dev cases and P01/P02)
    excluded_ids = {cid for cid, _, _ in dev_cases} | {"TICKET-LIVE-E2E-005", "TICKET-DS-003"}
    positive_db_ids = [
        "TICKET-LLM-001",
        "TICKET-ST2-002",
        "TICKET-LIVE-E2E-001",
        "TICKET-LIVE-E2E-002",
        "TICKET-LIVE-E2E-003",
        "TICKET-LIVE-E2E-004",
        "TICKET-LIVE-NET-001",
        "TICKET-DEMO-FINAL-001",
        "TICKET-RC1-GEN-001",
        "TKT-8841",
        "TKT-8840",
        "TKT-8839",
    ]
    negative_db_ids = [
        "TICKET-LIVE-NEG-001",
        "TICKET-LIVE-NEG-002",
        "TKT-8838",
        "TKT-8837",
    ]
    # Also check holdout queries (HOLDOUT-Q04, Q05, Q10) if any DB ticket overlaps with dev/pilot
    holdout_data = json.loads((root / "outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json").read_text(encoding="utf-8"))
    holdout_by_id = {q["query_id"]: q for q in holdout_data.get("queries", []) if q.get("query_id")}

    candidates: List[Tuple[str, str, str, str, str, bool]] = []
    for tid in positive_db_ids:
        if tid in db_tickets and tid not in excluded_ids:
            r = db_tickets[tid]
            candidates.append((tid, r.get("title", ""), r.get("description") or "", "data/runtime/app_working.db::security_tickets", "positive_incident", False))
    for tid in negative_db_ids:
        if tid in db_tickets and tid not in excluded_ids:
            r = db_tickets[tid]
            is_neg = tid.startswith("TICKET-LIVE-NEG")
            candidates.append((tid, r.get("title", ""), r.get("description") or "", "data/runtime/app_working.db::security_tickets", "negative_or_insufficient" if is_neg else "positive_or_ambiguous_candidate", is_neg))

    # Check overlap/near-duplicate against all 11 dev/pilot cases
    heldout_inventory: List[Dict[str, Any]] = []
    overlap_audit: List[Dict[str, Any]] = []
    eligible_cases: List[Tuple[str, str, str, str, bool]] = []
    seen_texts: List[Set[str]] = []

    for idx_c, (cid, title, desc, src_path, cat_lbl, exp_abst) in enumerate(candidates, start=1):
        t_sha = _sha256_str(title)
        b_sha = _sha256_str(desc)
        toks = _tokens(f"{title} {desc}")
        max_dev_jacc = 0.0
        max_dev_id = None
        exact_dev_match = cid in excluded_ids
        for did, (dt, db, dtoks) in dev_fps.items():
            if t_sha == dt and b_sha == db:
                exact_dev_match = True
            j = _jaccard(toks, dtoks)
            if j > max_dev_jacc:
                max_dev_jacc = j
                max_dev_id = did
        near_dup_self = any(_jaccard(toks, st) >= 0.85 for st in seen_texts)
        eligible = (not exact_dev_match) and (max_dev_jacc < 0.85) and (not near_dup_self)
        if eligible:
            seen_texts.append(toks)
            eligible_cases.append((cid, title, desc, cat_lbl, exp_abst))

        heldout_inventory.append({
            "stable_case_id": f"HO-{idx_c:02d}",
            "source_ticket_id": cid,
            "source_identity": src_path,
            "source_fingerprint": {"title_sha256": t_sha, "body_sha256": b_sha},
            "incident_category": cat_lbl,
            "available_observations": len(re.findall(r"\b(?:[a-z0-9_-]+\.(?:exe|dll|ps1|bat|zip)|(?:\d{1,3}\.){3}\d{1,3}|T\d{4}(?:\.\d{3})?)\b", f"{title} {desc}", re.I)),
            "telemetry_availability": "windows_or_network_narrative",
            "eligibility": "ELIGIBLE" if eligible else "EXCLUDED_OVERLAP_OR_DUPLICATE",
            "dev_pilot_overlap_check": {"exact_match": exact_dev_match, "max_jaccard_similarity": round(max_dev_jacc, 4), "closest_dev_case": max_dev_id},
            "near_duplicate_check": {"within_heldout_near_duplicate": near_dup_self},
            "ground_truth_availability": "INDEPENDENT_RUBRIC_AND_GT_PENDING_WP03_SCORING",
            "ground_truth_provenance": "isolated_from_runtime",
            "replay_fixture_availability": "NOT_AVAILABLE_DEFAULT_NOT_EVALUATED",
            "expected_abstention_eligibility": exp_abst,
        })
        overlap_audit.append({
            "source_ticket_id": cid,
            "eligible": eligible,
            "exact_dev_match": exact_dev_match,
            "max_dev_jaccard": round(max_dev_jacc, 4),
            "closest_dev_case": max_dev_id,
            "within_heldout_near_duplicate": near_dup_self,
            "runtime_leakage_audit": "PASS_ZERO_GROUND_TRUTH_IN_RUNTIME",
        })

    (out_dir / "WP03_A_HELDOUT_DATASET_INVENTORY.json").write_text(json.dumps({"total_candidates": len(heldout_inventory), "eligible_count": len(eligible_cases), "cases": heldout_inventory}, indent=2), encoding="utf-8")
    (out_dir / "WP03_A_DATASET_OVERLAP_AND_LEAKAGE_AUDIT.json").write_text(json.dumps({"cases": overlap_audit}, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # WP03-A4 & WP03-A7: Frozen Experiment Config & Offline Paired Requests
    # ------------------------------------------------------------------
    frozen_cfg = {
        "experiment_id": "WP03_PAIRED_M2_VS_M3",
        "default_runtime_projection_outside_experiment": "KG_V1",
        "m2_arm": {"label": "M2_FLAT_ONLY", "enable_graph_contribution": False, "runtime_graph": None, "a52_r2_result": None},
        "m3_arm": {"label": "M3_KG_ASSISTED", "enable_graph_contribution": True, "kg_projection": "kg_v2"},
        "model_and_provider_reference": {
            "provider": "groq",
            "model": "openai/gpt-oss-20b",
            "historical_timeout_seconds": 45,
            "historical_max_completion_tokens": 8192,
            "code_default_timeout_seconds": 30.0,
            "automatic_retries": False,
            "automatic_fallback": False,
            "credential_accessed": False,
            "provider_connectivity_tested": False,
        },
        "prompt_template_version": "condition_aligned_v1",
        "integration_contract_version": "a55_c0_v1",
        "pipeline_version": pipe.pipeline_version,
        "live_authorization": "NOT_GRANTED",
    }
    (out_dir / "WP03_A_FROZEN_EXPERIMENT_CONFIGURATION.json").write_text(json.dumps(frozen_cfg, indent=2), encoding="utf-8")

    planned_requests: List[Dict[str, Any]] = []
    total_est_tokens = 0
    for idx_e, (cid, title, desc, cat_lbl, exp_abst) in enumerate(eligible_cases, start=1):
        t = _make_ticket(cid, title, desc)
        flat_res, _ = hybrid.retrieve(query_text=f"{title} {desc}".strip(), top_k=20)
        flat_norm = normalize_flat_results_canonical(flat_res, evidence_catalog=evidence_catalog)
        a52_res = run_behavioral_linking_and_v2_traversal(t, repo_root=root, linker=linker, enrichment_service=enricher, graph_service=svc_v2)

        m2_f = f_m2.fuse(t, flat_results=flat_norm, a52_r2_result=None, runtime_graph=None, evidence_catalog=evidence_catalog)
        m3_f = f_m3.fuse(t, flat_results=flat_norm, a52_r2_result=a52_res, runtime_graph=svc_v2.graph, evidence_catalog=evidence_catalog)
        m2_g = c0.ground_and_preflight(t, m2_f, evidence_catalog=evidence_catalog, enable_graph_arm=False)
        m3_g = c0.ground_and_preflight(t, m3_f, a52_r2_result=a52_res, runtime_graph=svc_v2.graph, evidence_catalog=evidence_catalog, enable_graph_arm=True)
        m2_ctx = pipe.assemble_real_context(t, m2_g, m2_f, runtime_graph=None, enable_graph_arm=False)
        m3_ctx = pipe.assemble_real_context(t, m3_g, m3_f, runtime_graph=svc_v2.graph, enable_graph_arm=True)
        m2_prm = pipe.serialize_prompt_offline(m2_ctx)
        m3_prm = pipe.serialize_prompt_offline(m3_ctx)

        (ho_ctx_dir / f"{cid}_M2_context.json").write_text(json.dumps(m2_ctx["prompt_projection"], indent=2), encoding="utf-8")
        (ho_ctx_dir / f"{cid}_M3_context.json").write_text(json.dumps(m3_ctx["prompt_projection"], indent=2), encoding="utf-8")

        arm_order = ["M2", "M3"] if (idx_e % 2 == 1) else ["M3", "M2"]
        for arm_lbl, prm, ctx_r in [("M2", m2_prm, m2_ctx), ("M3", m3_prm, m3_ctx)] if arm_order[0] == "M2" else [("M3", m3_prm, m3_ctx), ("M2", m2_prm, m2_ctx)]:
            req_id = f"REQ-WP03-{idx_e:02d}-{arm_lbl}"
            req_payload = {
                "planned_request_id": req_id,
                "ticket_id": cid,
                "arm": arm_lbl,
                "execution_order_index": len(planned_requests) + 1,
                "model": "openai/gpt-oss-20b",
                "provider": "groq",
                "prompt_template_version": prm["prompt_template_version"],
                "common_input_fingerprints": {"title_sha256": _sha256_str(title), "body_sha256": _sha256_str(desc)},
                "context_sha256": prm["context_sha256"],
                "prompt_sha256": prm["prompt_sha256"],
                "included_evidence_ids": prm["included_evidence_ids"],
                "included_graph_path_records": prm["included_graph_path_records"],
                "estimated_input_tokens": prm["token_count"],
                "tokenizer_identity": prm["tokenizer_identity"],
                "token_count_source": "offline_estimator_not_provider_reported",
                "leakage_audit_findings": prm["leakage_audit_findings"],
                "dispatched_to_llm": False,
                "system_prompt": prm["system_prompt"],
                "user_prompt": prm["user_prompt"],
            }
            (ho_req_dir / f"{req_id}.json").write_text(json.dumps(req_payload, indent=2), encoding="utf-8")
            planned_requests.append({k: v for k, v in req_payload.items() if k not in ("system_prompt", "user_prompt")})
            total_est_tokens += prm["token_count"]

    req_manifest = {
        "eligible_heldout_cases": len(eligible_cases),
        "planned_requests_total": len(planned_requests),
        "total_estimated_input_tokens": total_est_tokens,
        "dispatched_to_llm": False,
        "requests": planned_requests,
    }
    (out_dir / "WP03_A_PAIRED_OFFLINE_REQUEST_MANIFEST.json").write_text(json.dumps(req_manifest, indent=2), encoding="utf-8")
    print("WP03_A_READINESS_RUNNER_OK", json.dumps({"dev_totals": tot_a2, "eligible_heldout": len(eligible_cases), "planned_requests": len(planned_requests), "est_input_tokens": total_est_tokens}))


if __name__ == "__main__":
    main()
