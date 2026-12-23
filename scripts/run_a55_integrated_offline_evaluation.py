"""AW09-WP02A.5-A5.5 — Executable Repository-Local Integrated Offline Diagnostic Runner (C1–C6)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.detection_spec.detection_spec_models import (
    DetectionFilter,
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


def _find_pilot_tickets(root: Path):
    p01_d, p02_d = None, None
    for dbp in root.rglob("*.db"):
        if ".venv" in str(dbp):
            continue
        try:
            con = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True)
            for (tname,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                cols = [r[1] for r in con.execute(f"PRAGMA table_info({tname})").fetchall()]
                if "ticket_id" in cols:
                    for row in con.execute(f"SELECT * FROM {tname}").fetchall():
                        rec = dict(zip(cols, row))
                        if rec.get("ticket_id") == "TICKET-LIVE-E2E-005" and p01_d is None:
                            p01_d = rec
                        elif rec.get("ticket_id") == "TICKET-DS-003" and p02_d is None:
                            p02_d = rec
            con.close()
        except Exception:
            pass
    return p01_d, p02_d


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    a52_dir = root / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_behavioral_entity_linking"
    out_dir = root / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a55_integrated_offline_evaluation"
    prompts_dir = out_dir / "artifacts/prompts"
    sigma_dir = out_dir / "artifacts/sigma"
    contexts_dir = out_dir / "artifacts/contexts"
    for d in (out_dir, prompts_dir, sigma_dir, contexts_dir):
        d.mkdir(parents=True, exist_ok=True)

    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)

    # ------------------------------------------------------------------
    # C1: Residual Counterexample Trace
    # ------------------------------------------------------------------
    t_ce = SimpleNamespace(ticket_id="C1-CE", title="Proc", description="Win proc", observables=[], platform="windows", telemetry_source=None)
    f_ce = {
        "source_ticket_identity": {"ticket_id": "C1-CE"},
        "source_text_fingerprints": {
            "title_sha256": hashlib.sha256(b"Proc").hexdigest(),
            "body_sha256": hashlib.sha256(b"Win proc").hexdigest(),
        },
        "kg_projection": "disabled",
        "selected_records": [{
            "evidence_id": "ev-ce-1",
            "source": "cti_realm",
            "source_record_id": "sr-ce-1",
            "evidence_role": "observation",
            "raw_value": "process_creation: Image equals alpha.exe AND CommandLine contains beta",
            "origin": "FLAT_ONLY",
            "effective_graph_support": False,
        }],
    }
    cat_ce = {"ev-ce-1": {**f_ce["selected_records"][0]}}
    g_ce = c0.ground_and_preflight(t_ce, f_ce, evidence_catalog=cat_ce, enable_graph_arm=False)

    sels_valid = [
        {"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-ce-1"]},
        {"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-ce-1"]},
    ]
    c1_trace = {
        "source_expression": f_ce["selected_records"][0]["raw_value"],
        "1_replace_and_with_or": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": sels_valid, "condition": "sel_0 or sel_1"}),
        "2_negate_source_positive": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": sels_valid, "condition": "not sel_0 and sel_1"}),
        "3_unsupported_filter": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": sels_valid, "filters": [{"filter_id": "flt_0", "field": "User", "operator": "equals", "value": "admin", "evidence_ids": ["ev-ce-1"]}], "condition": "sel_0 and sel_1 and not flt_0"}),
        "4_schema_process_creation_to_sysmon": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"service": "sysmon"}, "selections": sels_valid, "condition": "sel_0 and sel_1"}),
        "5_valid_equivalent_reordered": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": sels_valid, "condition": "(sel_1 and sel_0)"}),
    }
    (out_dir / "A55_C1_RESIDUAL_COUNTEREXAMPLE_TRACE.json").write_text(json.dumps(c1_trace, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # C4 & C5: Controlled Synthetic Proposals (15 categories) + Sigma Compilation
    # ------------------------------------------------------------------
    ctx_ce = pipe.assemble_real_context(t_ce, g_ce, f_ce, runtime_graph=None, enable_graph_arm=False)
    t_other = SimpleNamespace(ticket_id="C4-OTHER", title="Other", description="Other", observables=[], platform="windows", telemetry_source=None)
    t_benign = SimpleNamespace(ticket_id="C4-BENIGN", title="Benign", description="Benign routine", observables=[], platform="windows", telemetry_source=None)
    f_ref = {
        "source_ticket_identity": {"ticket_id": "C1-CE"},
        "source_text_fingerprints": f_ce["source_text_fingerprints"],
        "kg_projection": "disabled",
        "selected_records": [{
            "evidence_id": "ev-ref-1",
            "source": "mitre_attack",
            "source_record_id": "AN-1",
            "evidence_role": "reference_knowledge",
            "raw_value": "process_creation: Image equals alpha.exe AND CommandLine contains beta",
            "origin": "FLAT_ONLY",
            "effective_graph_support": False,
        }],
    }
    g_ref = c0.ground_and_preflight(t_ce, f_ref, evidence_catalog={"ev-ref-1": {**f_ref["selected_records"][0]}}, enable_graph_arm=False)

    f_neg = {
        "source_ticket_identity": {"ticket_id": "C1-CE"},
        "source_text_fingerprints": f_ce["source_text_fingerprints"],
        "kg_projection": "disabled",
        "selected_records": [{
            "evidence_id": "ev-neg-1",
            "source": "cti_realm",
            "source_record_id": "sr-neg-1",
            "evidence_role": "observation",
            "raw_value": "process_creation: do not alert on Image equals svchost.exe",
            "origin": "FLAT_ONLY",
            "effective_graph_support": False,
        }],
    }
    g_neg = c0.ground_and_preflight(t_ce, f_neg, evidence_catalog={"ev-neg-1": {**f_neg["selected_records"][0]}}, enable_graph_arm=False)

    f_narr = {
        "source_ticket_identity": {"ticket_id": "C1-CE"},
        "source_text_fingerprints": f_ce["source_text_fingerprints"],
        "kg_projection": "disabled",
        "selected_records": [{
            "evidence_id": "ev-narr-1",
            "source": "mitre_attack",
            "source_record_id": "AN-NARR",
            "evidence_role": "reference_knowledge",
            "raw_value": "Adversaries may abuse PowerShell to execute obfuscated commands.",
            "origin": "FLAT_ONLY",
            "effective_graph_support": False,
        }],
    }
    g_narr = c0.ground_and_preflight(t_ce, f_narr, evidence_catalog={"ev-narr-1": {**f_narr["selected_records"][0]}}, enable_graph_arm=False)

    f_benign = {
        "source_ticket_identity": {"ticket_id": "C4-BENIGN"},
        "source_text_fingerprints": {
            "title_sha256": hashlib.sha256(b"Benign").hexdigest(),
            "body_sha256": hashlib.sha256(b"Benign routine").hexdigest(),
        },
        "kg_projection": "disabled",
        "selected_records": [],
    }
    g_benign = c0.ground_and_preflight(t_benign, f_benign, evidence_catalog={}, enable_graph_arm=False)

    valid_spec_model = DetectionSpecification(
        ticket_id="C1-CE",
        evidence_bundle_id=ctx_ce["evidence_bundle"].bundle_id,
        title="Controlled Synthetic Alpha Beta Rule",
        detection_objective="Controlled synthetic verification fixture",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-ce-1"]),
        selection_conditions=[
            DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-ce-1"]),
            DetectionSelection(selection_id="sel_1", field="CommandLine", operator=SelectionOperator.CONTAINS, value="beta", evidence_ids=["ev-ce-1"]),
        ],
        condition="sel_0 and sel_1",
        rationale="Controlled synthetic fixture grounded in ev-ce-1.",
        evidence_ids=["ev-ce-1"],
        validation_status=ValidationStatus.VERIFIED,
    )

    c4_valid_res = pipe.verify_and_compile_controlled_proposal(t_ce, g_ce, ctx_ce, valid_spec_model)
    c4_trace = {
        "controlled_synthetic_notice": "All proposals below are explicitly labeled controlled synthetic fixtures, NOT LLM-generated outputs.",
        "categories": {
            "1_valid_source_supported_predicate": c4_valid_res["c0_verification"],
            "2_valid_compatible_reference_guided_candidate": c0.verify_proposed_detection_spec(t_ce, g_ref, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-ref-1"]}, {"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-ref-1"]}], "condition": "sel_0 and sel_1"}),
            "3_wrong_field_value_binding": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "alpha.exe", "evidence_ids": ["ev-ce-1"]}], "condition": "sel_0"}),
            "4_unsupported_operator_substitution": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "contains", "value": "alpha.exe", "evidence_ids": ["ev-ce-1"]}], "condition": "sel_0"}),
            "5_unsupported_filter": c1_trace["3_unsupported_filter"],
            "6_invalid_condition_identifier": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": sels_valid, "condition": "sel_0 and nonexistent"}),
            "7_changed_boolean_meaning": c1_trace["1_replace_and_with_or"],
            "8_negated_contradiction": c0.verify_proposed_detection_spec(t_ce, g_neg, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "svchost.exe", "evidence_ids": ["ev-neg-1"]}], "condition": "sel_0"}),
            "9_incompatible_logsource": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "network_connection"}, "selections": sels_valid, "condition": "sel_0 and sel_1"}),
            "10_unsupported_telemetry_mapping": c1_trace["4_schema_process_creation_to_sysmon"],
            "11_empty_or_malformed_value": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "", "evidence_ids": ["ev-ce-1"]}], "condition": "sel_0"}),
            "12_missing_evidence_citation": c0.verify_proposed_detection_spec(t_ce, g_ce, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": []}], "condition": "sel_0"}),
            "13_cross_ticket_citation": c0.verify_proposed_detection_spec(t_other, g_ce, {"logsource": {"category": "process_creation"}, "selections": sels_valid, "condition": "sel_0 and sel_1"}),
            "14_narrative_only_without_predicate_verification": c0.verify_proposed_detection_spec(t_ce, g_narr, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "powershell", "evidence_ids": ["ev-narr-1"]}], "condition": "sel_0"}),
            "15_benign_or_insufficient_incident_abstention": {"eligible_for_llm_proposal": g_benign["pre_generation_grounding_bundle"]["eligible_for_llm_proposal"], "verification": c0.verify_proposed_detection_spec(t_benign, g_benign, {"logsource": {"category": "process_creation"}, "selections": [], "condition": "sel_0"})},
        },
    }
    (out_dir / "A55_C4_PROPOSAL_VERIFICATION_TRACE.json").write_text(json.dumps(c4_trace, indent=2), encoding="utf-8")

    c5_trace = {
        "controlled_synthetic_notice": "Compilation and validation exercised on controlled synthetic proposal; NOT an LLM-generated rule and NOT proof of detection effectiveness.",
        "spec_validator": c4_valid_res["spec_validator"],
        "sigma_compilation": c4_valid_res["sigma_compilation"],
    }
    if c4_valid_res["sigma_compilation"] and c4_valid_res["sigma_compilation"].get("yaml_content"):
        (sigma_dir / "synthetic_alpha_beta_rule.yml").write_text(c4_valid_res["sigma_compilation"]["yaml_content"], encoding="utf-8")
    (out_dir / "A55_C5_SIGMA_COMPILATION_AND_REPLAY_TRACE.json").write_text(json.dumps(c5_trace, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # C2, C3, C6: 11-Case Integrated Offline Evaluation (M2 vs M3)
    # ------------------------------------------------------------------
    p01_d, p02_d = _find_pilot_tickets(root)
    assert p01_d and p02_d
    dev_manifest = json.loads((a52_dir / "DEVELOPMENT_CASE_MANIFEST.json").read_text(encoding="utf-8"))
    cases = [(c["case_id"], c["title"], c["text"]) for c in dev_manifest["cases"]]
    cases.extend([
        ("P01", p01_d.get("title", ""), p01_d.get("description") or p01_d.get("raw_text", "")),
        ("P02", p02_d.get("title", ""), p02_d.get("description") or p02_d.get("raw_text", "")),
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

    c2_trace: Dict[str, Any] = {"cases": []}
    c3_trace: Dict[str, Any] = {"cases": []}
    c6_trace: Dict[str, Any] = {"cases": [], "totals": {}}
    neg_reconcil: Dict[str, Any] = {"zero_discovery_cases": []}

    priority_ids = {
        ("DEV-NL-01", "facf1181-42cf-5013-b93a-dc9d0e0d7845"),
        ("DEV-NONSTIX-01", "55efacab-f33d-5aa9-8b41-f569e68f9b37"),
    }
    kg_audit: Dict[str, Any] = {"priority_kg_only_cases": [], "dual_origin_cases": []}

    tot = {
        "m2_selected": 0, "m3_selected": 0, "m2_admitted": 0, "m3_admitted": 0,
        "m2_context_included": 0, "m3_context_included": 0,
        "m2_prompt_included": 0, "m3_prompt_included": 0,
        "graph_discovered": 0, "relational_contributions": 0,
        "dual_origin_contributions": 0, "kg_only_contributions": 0,
    }

    for tid, title, desc in cases:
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

        # Save sanitized context & prompt artifacts
        (contexts_dir / f"{tid}_M2_context.json").write_text(json.dumps(m2_ctx["prompt_projection"], indent=2), encoding="utf-8")
        (contexts_dir / f"{tid}_M3_context.json").write_text(json.dumps(m3_ctx["prompt_projection"], indent=2), encoding="utf-8")
        (prompts_dir / f"{tid}_M2_prompt.json").write_text(json.dumps({k: v for k, v in m2_prm.items() if k != "system_prompt"}, indent=2), encoding="utf-8")
        (prompts_dir / f"{tid}_M3_prompt.json").write_text(json.dumps({k: v for k, v in m3_prm.items() if k != "system_prompt"}, indent=2), encoding="utf-8")

        c2_trace["cases"].append({
            "ticket_id": tid,
            "m2_context_sha256": m2_ctx["context_sha256"],
            "m3_context_sha256": m3_ctx["context_sha256"],
            "m2_included_evidence_ids": m2_ctx["included_evidence_ids"],
            "m3_included_evidence_ids": m3_ctx["included_evidence_ids"],
            "m3_included_graph_paths": m3_ctx["included_graph_paths"],
            "m2_item_lifecycle": m2_ctx["item_lifecycle"],
            "m3_item_lifecycle": m3_ctx["item_lifecycle"],
            "m2_latency_ms": m2_ctx["context_assembly_latency_ms"],
            "m3_latency_ms": m3_ctx["context_assembly_latency_ms"],
        })
        c3_trace["cases"].append({
            "ticket_id": tid,
            "prompt_template_version": m3_prm["prompt_template_version"],
            "m2_prompt_sha256": m2_prm["prompt_sha256"],
            "m3_prompt_sha256": m3_prm["prompt_sha256"],
            "m2_chars": m2_prm["total_chars"],
            "m3_chars": m3_prm["total_chars"],
            "m2_bytes": m2_prm["total_bytes"],
            "m3_bytes": m3_prm["total_bytes"],
            "m2_tokens": m2_prm["token_count"],
            "m3_tokens": m3_prm["token_count"],
            "tokenizer_identity": m3_prm["tokenizer_identity"],
            "m2_included_evidence_ids": m2_prm["included_evidence_ids"],
            "m3_included_evidence_ids": m3_prm["included_evidence_ids"],
            "m3_included_graph_path_records": m3_prm["included_graph_path_records"],
            "m2_leakage_audit_findings": m2_prm["leakage_audit_findings"],
            "m3_leakage_audit_findings": m3_prm["leakage_audit_findings"],
            "m2_lifecycle": m2_prm["lifecycle"],
            "m3_lifecycle": m3_prm["lifecycle"],
            "m2_latency_ms": m2_prm["prompt_serialization_latency_ms"],
            "m3_latency_ms": m3_prm["prompt_serialization_latency_ms"],
        })

        disc_ids = list(a52_res.get("discovered_evidence_ids") or [])
        m2_set = set(m2_ctx["included_evidence_ids"])
        m3_set = set(m3_ctx["included_evidence_ids"])

        # C3.1 audit for priority KG-only + dual-origin relational contributions
        for kc in m3_g["kg_contributions"]:
            ev_id = kc["evidence_id"]
            cat_r = evidence_catalog.get(ev_id, {})
            admitted_r = next((r for r in m3_g["pre_generation_grounding_bundle"]["admitted_canonical_records"] if r["evidence_id"] == ev_id), {})
            entry = {
                "ticket_id": tid,
                "evidence_id": ev_id,
                "origin": kc["origin"],
                "source": cat_r.get("source"),
                "source_record_id": cat_r.get("source_record_id"),
                "evidence_role": cat_r.get("evidence_role"),
                "evidence_type": cat_r.get("evidence_type"),
                "actual_source_text": cat_r.get("raw_value"),
                "originating_seed": kc["originating_seed"],
                "actual_path": kc["actual_path"],
                "relation_types": kc["relation_types"],
                "verified_path": admitted_r.get("verified_path"),
                "in_m2_context": ev_id in m2_set,
                "in_m3_context": ev_id in m3_set,
                "in_m3_serialized_prompt": ev_id in m3_prm["included_evidence_ids"],
            }
            if (tid, ev_id) in priority_ids or kc.get("genuinely_additional"):
                kg_audit["priority_kg_only_cases"].append(entry)
            else:
                kg_audit["dual_origin_cases"].append(entry)

        c6_trace["cases"].append({
            "ticket_id": tid,
            "flat_candidate_ids": [r.evidence_id for r in flat_norm],
            "kg_discovery_ids": disc_ids,
            "m2_fusion_selected_ids": m2_f["selected_evidence_ids"],
            "m3_fusion_selected_ids": m3_f["selected_evidence_ids"],
            "m2_preflight_admitted_ids": m2_g["pre_generation_grounding_bundle"]["selected_evidence_ids"],
            "m3_preflight_admitted_ids": m3_g["pre_generation_grounding_bundle"]["selected_evidence_ids"],
            "m2_context_included_ids": m2_ctx["included_evidence_ids"],
            "m3_context_included_ids": m3_ctx["included_evidence_ids"],
            "m2_prompt_included_ids": m2_prm["included_evidence_ids"],
            "m3_prompt_included_ids": m3_prm["included_evidence_ids"],
            "m3_validated_relationship_paths": m3_g["kg_contributions"],
            "canonical_support_diff_m3_minus_m2": sorted(set(map(tuple, m3_g["canonical_support_keys"])) - set(map(tuple, m2_g["canonical_support_keys"]))),
            "m2_narrative_count": len(m2_g["pre_generation_grounding_bundle"]["narrative_support_items"]),
            "m3_narrative_count": len(m3_g["pre_generation_grounding_bundle"]["narrative_support_items"]),
            "m2_prompt_tokens": m2_prm["token_count"],
            "m3_prompt_tokens": m3_prm["token_count"],
            "m2_context_latency_ms": m2_ctx["context_assembly_latency_ms"],
            "m3_context_latency_ms": m3_ctx["context_assembly_latency_ms"],
            "m2_prompt_latency_ms": m2_prm["prompt_serialization_latency_ms"],
            "m3_prompt_latency_ms": m3_prm["prompt_serialization_latency_ms"],
            "m2_m3_context_identical": m2_ctx["context_sha256"] == m3_ctx["context_sha256"],
            "m2_m3_prompt_identical": m2_prm["prompt_sha256"] == m3_prm["prompt_sha256"],
        })

        if len(disc_ids) == 0:
            neg_reconcil["zero_discovery_cases"].append({
                "ticket_id": tid,
                "m2_selected_count": len(m2_f["selected_evidence_ids"]),
                "m3_selected_count": len(m3_f["selected_evidence_ids"]),
                "m2_admitted_count": m2_g["preflight"]["admitted_count"],
                "m3_admitted_count": m3_g["preflight"]["admitted_count"],
                "m2_context_count": len(m2_ctx["included_evidence_ids"]),
                "m3_context_count": len(m3_ctx["included_evidence_ids"]),
                "identical_context_sha256": m2_ctx["context_sha256"] == m3_ctx["context_sha256"],
                "identical_prompt_sha256": m2_prm["prompt_sha256"] == m3_prm["prompt_sha256"],
            })

        tot["m2_selected"] += len(m2_f["selected_evidence_ids"])
        tot["m3_selected"] += len(m3_f["selected_evidence_ids"])
        tot["m2_admitted"] += m2_g["preflight"]["admitted_count"]
        tot["m3_admitted"] += m3_g["preflight"]["admitted_count"]
        tot["m2_context_included"] += len(m2_ctx["included_evidence_ids"])
        tot["m3_context_included"] += len(m3_ctx["included_evidence_ids"])
        tot["m2_prompt_included"] += len(m2_prm["included_evidence_ids"])
        tot["m3_prompt_included"] += len(m3_prm["included_evidence_ids"])
        tot["graph_discovered"] += len(disc_ids)
        tot["relational_contributions"] += len(m3_g["kg_contributions"])
        tot["dual_origin_contributions"] += sum(1 for k in m3_g["kg_contributions"] if k.get("flat_independently_supplies"))
        tot["kg_only_contributions"] += sum(1 for k in m3_g["kg_contributions"] if k.get("genuinely_additional"))
        print(f"{tid}: disc={len(disc_ids)} m2_ctx={len(m2_ctx['included_evidence_ids'])} m3_ctx={len(m3_ctx['included_evidence_ids'])} m2_prm={len(m2_prm['included_evidence_ids'])} m3_prm={len(m3_prm['included_evidence_ids'])} kg_rel={len(m3_g['kg_contributions'])}")

    c6_trace["totals"] = tot
    (out_dir / "A55_C2_ACTUAL_CONTEXT_ASSEMBLY_TRACE.json").write_text(json.dumps(c2_trace, indent=2), encoding="utf-8")
    (out_dir / "A55_C3_PROMPT_SERIALIZATION_TRACE.json").write_text(json.dumps(c3_trace, indent=2), encoding="utf-8")
    (out_dir / "A55_C3_KG_CONTEXT_CONTRIBUTION_TRACE.json").write_text(json.dumps(kg_audit, indent=2), encoding="utf-8")
    (out_dir / "A55_C6_M2_M3_INTEGRATED_COMPARISON.json").write_text(json.dumps(c6_trace, indent=2), encoding="utf-8")
    (out_dir / "A55_C6_NEGATIVE_CONTROL_RECONCILIATION.json").write_text(json.dumps(neg_reconcil, indent=2), encoding="utf-8")
    print("A55_INTEGRATED_DIAGNOSTICS_OK", json.dumps(tot))


if __name__ == "__main__":
    main()
