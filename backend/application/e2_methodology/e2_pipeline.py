"""Retained E2 (task03j_e2_brgdg_v1) Application Execution Pipeline.

Reuses verified E2 modules without modifying frozen research artifacts:
- GSEL V2 behavioral candidate bundle (`gsel_v2.py`)
- Canonical candidate registry (`task03e_recovery.py`)
- Behavioral requirement extraction, mapping, and feasibility (`task03j_e_brgdg.py`)
- Constrained selection payload & Ollama chat schema (`task03j_e1_brgdg.py`, `task03j_a_brgdg.py`)
- E2 C0 verification & canonicalization (`task03g_evaluator.py`)
- Behavioral verification (`task03j_e2_brgdg.py`)
- Deterministic Sigma compilation & external validation
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.application.e2_methodology.providers import (
    E2ProviderResult,
    E2ProviderUnavailableError,
    resolve_e2_provider,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.detection_spec.gsel_v2 import (
    GselV2GroundingBundle,
    build_gsel_v2_behavioral_bundle,
    materialize_gsel_v2_candidates,
)
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.external_sigma_validator import ExternalSigmaValidator
from backend.rule_validation.sigma_validation_models import ValidationStatusLevel
from backend.services.task03e_recovery import build_canonical_candidate_registry
from backend.services.task03g_evaluator import (
    _build_val_ctx,
    canonicalize_task03g_spec,
    verify_task03g_c0,
)
from backend.services.task03i_c_methodology import build_task03i_c_selection_payload
from backend.services.task03j_a_brgdg import (
    BrgdgSelectionDecision,
    build_brgdg_response_schema,
)
from backend.services.task03j_e1_brgdg import (
    build_task03j_e1_ollama_chat_payload,
    build_task03j_e1_selection_payload,
)
from backend.services.task03j_e2_brgdg import (
    TASK03J_E2_VERSION,
    verify_task03j_e2_behavioral_completeness,
)
from backend.services.task03j_e_brgdg import (
    assess_task03j_e_feasibility,
    extract_behavioral_requirements_v2,
    map_requirements_to_candidates_v2,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ARTIFACTS_ROOT = REPO_ROOT / "data" / "run_artifacts"
E2_RUNTIME_CONFIG: Dict[str, Any] = {
    "model": "gpt-oss:20b",
    "pinned_model_digest": "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe",
    "quantization": "MXFP4",
    "temperature": 0.0,
    "num_gpu": 0,
    "num_ctx": 16384,
    "num_predict": 6144,
    "http_timeout_seconds": 1800.0,
}


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _rel_or_abs(p: Path) -> str:
    try:
        return str(p.relative_to(REPO_ROOT)).replace("\\", "/")
    except ValueError:
        return str(p).replace("\\", "/")


def _write_json_artifact(run_dir: Path, name: str, data: Any) -> Dict[str, str]:
    run_dir.mkdir(parents=True, exist_ok=True)
    p = run_dir / name
    raw = json.dumps(data, indent=2, ensure_ascii=False, default=str).encode("utf-8")
    p.write_bytes(raw)
    return {"path": _rel_or_abs(p), "sha256": _sha256_bytes(raw)}


def _write_text_artifact(run_dir: Path, name: str, text: str) -> Dict[str, str]:
    run_dir.mkdir(parents=True, exist_ok=True)
    p = run_dir / name
    raw = text.encode("utf-8")
    p.write_bytes(raw)
    return {"path": _rel_or_abs(p), "sha256": _sha256_bytes(raw)}


@dataclass
class E2PipelineOutcome:
    """Structured outcome from executing retained E2 methodology on a live Security Ticket."""

    methodology_version: str = TASK03J_E2_VERSION
    terminal_status: str = "FAILED"  # COMPLETED | ABSTAINED | FAILED
    failure_code: Optional[str] = None
    failure_message: Optional[str] = None
    abstention_reason: Optional[str] = None
    artifacts: Dict[str, Dict[str, str]] = field(default_factory=dict)
    req_bundle_dict: Dict[str, Any] = field(default_factory=dict)
    req_mapping_dict: Dict[str, Any] = field(default_factory=dict)
    feasibility_dict: Dict[str, Any] = field(default_factory=dict)
    stage7_diagnostics: Dict[str, Any] = field(default_factory=dict)
    gsel_bundle_dict: Dict[str, Any] = field(default_factory=dict)
    alias_maps_dict: Dict[str, Any] = field(default_factory=dict)
    provider_result: Optional[E2ProviderResult] = None
    parsed_decision: Optional[Dict[str, Any]] = None
    c0_result: Optional[Dict[str, Any]] = None
    behavioral_verification: Optional[Dict[str, Any]] = None
    final_spec_dict: Optional[Dict[str, Any]] = None
    sigma_yaml: Optional[str] = None
    validation_result: Optional[Any] = None
    provider_executed: bool = False
    abstention_origin: Optional[str] = None
    stage_durations_ms: Dict[str, Optional[int]] = field(default_factory=dict)


def _resolve_decision_aliases(
    *,
    content_str: str,
    alias_maps: Dict[str, Any],
) -> Dict[str, Any]:
    try:
        raw_obj = json.loads(content_str)
        parsed = BrgdgSelectionDecision.model_validate(raw_obj)
    except Exception as exc:
        return {"ok": False, "failure_category": "DECISION_SCHEMA_INVALID", "errors": [str(exc)]}

    cand_map: Dict[str, str] = dict(alias_maps.get("candidate_alias_to_id") or {})
    graph_map: Dict[str, Any] = dict(alias_maps.get("graph_alias_to_item") or {})
    resolved_cids: List[str] = []
    for a in parsed.selected_aliases:
        if a not in cand_map:
            return {"ok": False, "failure_category": "UNAUTHORIZED_CANDIDATE_ALIAS", "errors": [f"Unknown candidate alias '{a}' in selected_aliases"]}
        resolved_cids.append(cand_map[a])

    resolved_graph: List[str] = []
    ev_util = parsed.evidence_utilization_and_graph_citations
    for ga in getattr(ev_util, "graph_evidence_aliases", []) or []:
        if ga not in graph_map:
            return {"ok": False, "failure_category": "UNAUTHORIZED_GRAPH_ALIAS", "errors": [f"Unknown graph alias '{ga}' in graph_evidence_aliases"]}
        resolved_graph.append(str(graph_map[ga].get("evidence_id") or ga))

    or_branches: List[str] = []
    for pg in parsed.predicate_groups:
        aliases_in_group = pg if isinstance(pg, list) else getattr(pg, "candidate_aliases", [])
        branch_ids: List[str] = []
        for a in aliases_in_group:
            if a not in cand_map:
                return {"ok": False, "failure_category": "UNAUTHORIZED_CANDIDATE_ALIAS", "errors": [f"Unknown candidate alias '{a}' in predicate_groups"]}
            branch_ids.append(cand_map[a])
        if branch_ids:
            or_branches.append(f"({' and '.join(branch_ids)})" if len(branch_ids) > 1 else branch_ids[0])

    for claim_list_name, claim_list in [
        ("global_required_claims", parsed.global_required_claims),
        ("branch_local_required_claims", parsed.branch_local_required_claims),
    ]:
        for a in (claim_list or []):
            if a not in cand_map:
                return {"ok": False, "failure_category": "UNAUTHORIZED_CANDIDATE_ALIAS", "errors": [f"Unknown candidate alias '{a}' in {claim_list_name}"]}
    for alt_group in (parsed.alternative_claim_groups or []):
        for a in (alt_group or []):
            if a not in cand_map:
                return {"ok": False, "failure_category": "UNAUTHORIZED_CANDIDATE_ALIAS", "errors": [f"Unknown candidate alias '{a}' in alternative_claim_groups"]}

    serialized_cond = " or ".join(or_branches) if or_branches else " and ".join(resolved_cids)

    return {
        "ok": True,
        "parsed": parsed,
        "resolved_candidate_ids": resolved_cids,
        "resolved_graph_aliases": resolved_graph,
        "serialized_condition": serialized_cond,
    }


def _finalize_manifest(
    run_dir: Path,
    *,
    run_id: str,
    outcome: E2PipelineOutcome,
) -> None:
    prov = outcome.provider_result
    manifest_payload = {
        "run_id": run_id,
        "methodology": TASK03J_E2_VERSION,
        "terminal_status": outcome.terminal_status,
        "failure_code": outcome.failure_code,
        "failure_message": outcome.failure_message,
        "abstention_reason": outcome.abstention_reason,
        "abstention_origin": outcome.abstention_origin,
        "provider_executed": outcome.provider_executed,
        "provider_mode": prov.provider_mode if prov else None,
        "model_identifier": prov.model_identifier if prov else None,
        "response_model_identifier": prov.response_model_identifier if prov else None,
        "model_digest": prov.model_digest if prov else None,
        "execution_origin": prov.execution_origin if prov else None,
        "transport_kind": prov.transport_kind if prov else None,
        "quantization_identity": prov.quantization_identity if prov else None,
        "dispatch_count": prov.dispatch_count if prov else 0,
        "response_count": prov.response_count if prov else 0,
        "stage_durations_ms": outcome.stage_durations_ms,
        "stage7_diagnostics": outcome.stage7_diagnostics or None,
        "artifacts": outcome.artifacts,
    }
    outcome.artifacts["manifest"] = _write_json_artifact(run_dir, "manifest.json", manifest_payload)


def run_retained_e2_pipeline(
    *,
    run_id: str,
    ticket_dict: Dict[str, Any],
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
    provider_mode: Optional[str] = None,
    artifacts_root: Optional[Path] = None,
    adapter_diagnostics: Optional[Dict[str, Any]] = None,
) -> E2PipelineOutcome:
    """Execute retained task03j_e2_brgdg_v1 methodology on a newly ingested Security Ticket."""
    run_dir = (artifacts_root or DEFAULT_ARTIFACTS_ROOT) / run_id
    outcome = E2PipelineOutcome()
    outcome.artifacts["ticket_input"] = _write_json_artifact(run_dir, "ticket_input.json", ticket_dict)
    outcome.artifacts["retrieved_evidence"] = _write_json_artifact(
        run_dir,
        "retrieved_evidence.json",
        {"observed_records": observed_records, "reference_records": reference_records},
    )

    logsource_cat = str(ticket_dict.get("logsource_category") or "unknown")
    title = str(ticket_dict.get("title") or ticket_dict.get("case_id") or run_id)

    t_context0 = time.perf_counter()

    # 1. GSEL V2 behavioral bundle & canonical candidate registry
    gsel_bundle: GselV2GroundingBundle = build_gsel_v2_behavioral_bundle(
        logsource_category=logsource_cat,
        detection_objective=title,
        observed_records=observed_records,
        reference_records=reference_records,
    )
    canonical_registry = build_canonical_candidate_registry(
        gsel_bundle=gsel_bundle,
        reference_records=reference_records,
    )
    outcome.gsel_bundle_dict = gsel_bundle.model_dump()
    outcome.artifacts["candidate_registry"] = _write_json_artifact(run_dir, "candidate_registry.json", canonical_registry)

    # 2. Behavioral requirement extraction & alias mapping
    fus_dict = {"observed_facts": observed_records, "reference_guidance": reference_records}
    req_bundle = extract_behavioral_requirements_v2(
        ticket=ticket_dict,
        gsel_bundle=gsel_bundle,
        fus=fus_dict,
    )
    base_sel = build_task03i_c_selection_payload(
        ticket=ticket_dict,
        fus=fus_dict,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        feasibility_summary={
            "feasibility_class": "PENDING",
            "structural_feasible": True,
            "grounding_feasible": True,
            "objective_compatible": True,
        },
    )
    base_alias_maps = dict(base_sel.get("alias_maps") or {})
    req_mapping = map_requirements_to_candidates_v2(
        req_bundle=req_bundle,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        alias_maps=base_alias_maps,
        attrs=[],
    )
    outcome.req_bundle_dict = req_bundle.model_dump() if hasattr(req_bundle, "model_dump") else dict(req_bundle)
    outcome.req_mapping_dict = req_mapping
    outcome.artifacts["requirements"] = _write_json_artifact(run_dir, "requirements.json", {"bundle": outcome.req_bundle_dict, "mapping": req_mapping})

    # 3. Deterministic feasibility assessment (abstention before LLM)
    feas = assess_task03j_e_feasibility(
        ticket=ticket_dict,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        alias_maps=base_alias_maps,
        req_bundle=req_bundle,
        req_mapping=req_mapping,
    )
    outcome.feasibility_dict = feas
    origin_counts: Dict[str, int] = {}
    for ref in reference_records:
        orig = str(ref.get("retrieval_origin") or ref.get("origin") or "UNKNOWN")
        origin_counts[orig] = origin_counts.get(orig, 0) + 1
    req_support_summary = [
        {
            "requirement_id": m.get("requirement_id"),
            "role": m.get("role"),
            "support_classification": m.get("support_classification"),
            "candidate_aliases": list(m.get("candidate_aliases") or []),
        }
        for m in list(req_mapping.get("mappings") or [])
    ]
    stage7_diag: Dict[str, Any] = {
        "adapter_diagnostics": adapter_diagnostics,
        "observed_records_count": len(observed_records),
        "reference_records_count": len(reference_records),
        "reference_origin_counts": origin_counts,
        "canonical_candidates_count": len((canonical_registry or {}).get("canonical_candidates") or []),
        "requirements_count": len((outcome.req_bundle_dict or {}).get("requirements") or []),
        "requirement_support_summary": req_support_summary,
        "feasibility_status": feas.get("feasibility_status"),
        "deterministic_feasible": bool(feas.get("deterministic_feasible")),
        "abstention_causes": list(feas.get("abstention_causes") or feas.get("infeasibility_reasons") or []),
    }
    outcome.stage7_diagnostics = stage7_diag
    outcome.artifacts["requirements"] = _write_json_artifact(
        run_dir,
        "requirements.json",
        {
            "bundle": outcome.req_bundle_dict,
            "mapping": req_mapping,
            "feasibility": feas,
            "stage7_diagnostics": stage7_diag,
        },
    )
    outcome.stage_durations_ms["CONTEXT_BUILT"] = max(0, int((time.perf_counter() - t_context0) * 1000))
    if not feas.get("deterministic_feasible"):
        outcome.terminal_status = "ABSTAINED"
        outcome.provider_executed = False
        outcome.abstention_origin = "PREFLIGHT_FEASIBILITY"
        outcome.abstention_reason = str(feas.get("feasibility_status") or "DETERMINISTIC_PREFLIGHT_ABSTENTION")
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    # 3b. Mandatory Authorization Boundary (FINAL07E):
    # Require at least one provenance-backed structured telemetry observation before provider dispatch.
    has_structured_telemetry = any(
        rec.get("source_kind") == "STRUCTURED_TELEMETRY" or rec.get("origin") == "ST1_RAW_TELEMETRY"
        for rec in observed_records
    )
    if not has_structured_telemetry:
        outcome.terminal_status = "ABSTAINED"
        outcome.provider_executed = False
        outcome.abstention_origin = "NARRATIVE_ONLY_OBSERVATION_GATE"
        outcome.abstention_reason = "STRUCTURED_TELEMETRY_REQUIRED_FOR_LIVE_DISPATCH"
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    # 4. Constrained selection request & alias maps
    feas_summary = {
        "feasibility_class": feas.get("feasibility_status", "FEASIBLE"),
        "structural_feasible": bool(feas.get("constraint_closure", {}).get("structural_feasibility", True)),
        "grounding_feasible": bool(feas.get("deterministic_feasible", True)),
        "objective_compatible": True,
        **feas,
    }
    sel_payload = build_task03j_e1_selection_payload(
        ticket=ticket_dict,
        fus=fus_dict,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        feasibility_summary=feas_summary,
        req_bundle=req_bundle,
        req_mapping=req_mapping,
    )
    alias_maps = sel_payload["alias_maps"]
    outcome.alias_maps_dict = alias_maps
    outcome.artifacts["alias_map"] = _write_json_artifact(run_dir, "alias_map.json", alias_maps)

    schema_dict = build_brgdg_response_schema()
    user_prompt_str = json.dumps(sel_payload["payload"], sort_keys=True, ensure_ascii=False)
    chat_payload = build_task03j_e1_ollama_chat_payload(
        user_prompt=user_prompt_str,
        runtime_config=E2_RUNTIME_CONFIG,
        schema_dict=schema_dict,
    )
    outcome.artifacts["selection_request"] = _write_json_artifact(run_dir, "selection_request.json", chat_payload)

    # 5. Provider selection (Controlled or authorized Ollama; no silent fallback)
    t_draft0 = time.perf_counter()
    try:
        provider = resolve_e2_provider(provider_mode)
        prov_res = provider.select(
            chat_payload=chat_payload,
            ticket=ticket_dict,
            req_bundle=req_bundle,
            alias_maps=alias_maps,
            gsel_bundle=gsel_bundle,
            req_mapping=req_mapping,
        )
    except E2ProviderUnavailableError as exc:
        outcome.stage_durations_ms["DRAFT_GENERATED"] = (
            exc.duration_ms if exc.duration_ms is not None else max(0, int((time.perf_counter() - t_draft0) * 1000))
        )
        if exc.effective_request:
            outcome.artifacts["selection_request"] = _write_json_artifact(
                run_dir, "selection_request.json", exc.effective_request
            )
        outcome.provider_executed = exc.dispatch_count > 0
        outcome.terminal_status = "FAILED"
        outcome.failure_code = exc.error_code
        outcome.failure_message = str(exc)
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    outcome.provider_result = prov_res
    outcome.provider_executed = True
    outcome.stage_durations_ms["DRAFT_GENERATED"] = prov_res.duration_ms
    # Persist the actual effective request and full response telemetry
    outcome.artifacts["selection_request"] = _write_json_artifact(run_dir, "selection_request.json", prov_res.raw_request)
    outcome.artifacts["selection_response"] = _write_json_artifact(
        run_dir,
        "selection_response.json",
        {
            "provider_mode": prov_res.provider_mode,
            "model_identifier": prov_res.model_identifier,
            "response_model_identifier": prov_res.response_model_identifier,
            "model_digest": prov_res.model_digest,
            "execution_origin": prov_res.execution_origin,
            "transport_kind": prov_res.transport_kind,
            "quantization_identity": prov_res.quantization_identity,
            "dispatch_count": prov_res.dispatch_count,
            "response_count": prov_res.response_count,
            "provider_outcome": prov_res.provider_outcome,
            "duration_ms": prov_res.duration_ms,
            "raw_response": prov_res.raw_response,
        },
    )

    # 6. Decision validation & alias resolution
    dec = _resolve_decision_aliases(content_str=prov_res.content_str, alias_maps=alias_maps)
    if not dec["ok"]:
        outcome.terminal_status = "FAILED"
        outcome.failure_code = dec["failure_category"]
        outcome.failure_message = "; ".join(dec["errors"])
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    parsed: BrgdgSelectionDecision = dec["parsed"]
    outcome.parsed_decision = parsed.model_dump()
    if parsed.abstain:
        outcome.terminal_status = "ABSTAINED"
        outcome.abstention_origin = "MODEL_ABSTENTION"
        outcome.abstention_reason = str(parsed.abstention_or_partial_scope_reason or "MODEL_ABSTENTION")
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    # 7. Candidate materialization
    t_ver0 = time.perf_counter()
    mat = materialize_gsel_v2_candidates(
        ticket_id=str(ticket_dict.get("case_id") or run_id),
        evidence_bundle_id=f"e2app_{run_id[:8]}",
        title=title,
        detection_objective=parsed.detection_objective,
        logsource_category=logsource_cat,
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gsel_bundle,
    )
    if mat.get("status") != "MATERIALIZED" or not mat.get("spec_dict"):
        outcome.stage_durations_ms["SPEC_VERIFIED"] = max(0, int((time.perf_counter() - t_ver0) * 1000))
        outcome.terminal_status = "FAILED"
        outcome.failure_code = "MATERIALIZATION_FAILED"
        outcome.failure_message = "; ".join(mat.get("errors") or ["Materialization failed"])
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    spec_dict = mat["spec_dict"]

    # 8. E2 C0 Verification
    c0_res = verify_task03g_c0(ticket=ticket_dict, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    outcome.c0_result = c0_res
    if not c0_res.get("c0_accepted"):
        outcome.stage_durations_ms["SPEC_VERIFIED"] = max(0, int((time.perf_counter() - t_ver0) * 1000))
        outcome.terminal_status = "FAILED"
        outcome.failure_code = "C0_REJECTED"
        outcome.failure_message = "; ".join(str(v) for v in (c0_res.get("c0_violations") or ["C0 rejected"]))
        outcome.artifacts["verification"] = _write_json_artifact(run_dir, "verification.json", {"c0": c0_res})
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    # 9. E2 Behavioral Completeness Verification (P43-P46)
    beh_ver = verify_task03j_e2_behavioral_completeness(
        ticket=ticket_dict,
        gsel_bundle=gsel_bundle,
        alias_maps=alias_maps,
        req_bundle=req_bundle,
        req_mapping=req_mapping,
        spec_dict=spec_dict,
        selected_aliases=parsed.selected_aliases,
        declared_global_claims=parsed.global_required_claims,
        declared_branch_local_claims=parsed.branch_local_required_claims,
        declared_alternative_groups=parsed.alternative_claim_groups,
        declared_unsupported_reqs=parsed.unsupported_or_unresolved_requirements,
        generated_objective=parsed.detection_objective,
        declared_requirement_coverage_claims=parsed.requirement_coverage_claims,
        cited_graph_aliases=dec["resolved_graph_aliases"],
        identified_requirements=parsed.identified_requirements,
        requirement_to_candidate_mappings=parsed.requirement_to_candidate_mappings,
        reduced_scope_explicit=parsed.reduced_scope_explicit,
        abstention_or_partial_scope_reason=parsed.abstention_or_partial_scope_reason,
        observed_facts=observed_records,
        reference_guidance=reference_records,
        allow_unambiguous_rank_refs=False,
    )
    outcome.behavioral_verification = beh_ver
    if not beh_ver.get("verified_structural_coverage"):
        outcome.stage_durations_ms["SPEC_VERIFIED"] = max(0, int((time.perf_counter() - t_ver0) * 1000))
        outcome.terminal_status = "FAILED"
        outcome.failure_code = "BEHAVIORAL_VERIFICATION_REJECTED"
        outcome.failure_message = "; ".join(str(v) for v in (beh_ver.get("violations") or ["Behavioral verification rejected"]))
        outcome.artifacts["verification"] = _write_json_artifact(run_dir, "verification.json", {"c0": c0_res, "behavioral_verification": beh_ver})
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    # 10. Canonicalization & Sigma Compilation & External Validation
    val_ctx = _build_val_ctx(ticket_dict, fus_dict, f"e2app_{run_id[:8]}")
    canon_res = canonicalize_task03g_spec(ticket=ticket_dict, spec_dict=spec_dict, gsel_bundle=gsel_bundle, validator_context=val_ctx)
    final_spec_dict = canon_res.get("canonical_spec_dict")
    outcome.stage_durations_ms["SPEC_VERIFIED"] = max(0, int((time.perf_counter() - t_ver0) * 1000))
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        outcome.terminal_status = "FAILED"
        outcome.failure_code = "CANONICALIZATION_FAILED"
        outcome.failure_message = "; ".join(canon_res.get("validator_messages") or ["Canonicalization failed"])
        outcome.artifacts["verification"] = _write_json_artifact(run_dir, "verification.json", {"c0": c0_res, "behavioral_verification": beh_ver, "canonicalization": canon_res})
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    outcome.final_spec_dict = final_spec_dict
    outcome.artifacts["verification"] = _write_json_artifact(run_dir, "verification.json", {"c0": c0_res, "behavioral_verification": beh_ver})
    outcome.artifacts["canonical_spec"] = _write_json_artifact(run_dir, "canonical_spec.json", final_spec_dict)

    t_comp0 = time.perf_counter()
    spec_model = DetectionSpecification.model_validate(final_spec_dict)
    comp = DeterministicSigmaCompiler().compile(spec_model, val_ctx)
    outcome.stage_durations_ms["RULE_COMPILED"] = max(0, int((time.perf_counter() - t_comp0) * 1000))
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        outcome.terminal_status = "FAILED"
        outcome.failure_code = "SIGMA_COMPILATION_FAILED"
        outcome.failure_message = "; ".join(e.message for e in comp.errors)
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    outcome.artifacts["sigma_rule"] = _write_text_artifact(run_dir, "sigma_rule.yml", comp.yaml_rule)

    t_val0 = time.perf_counter()
    ext_val = ExternalSigmaValidator().validate_yaml(comp.yaml_rule)
    outcome.validation_result = ext_val
    outcome.stage_durations_ms["RULE_VALIDATED"] = max(0, int((time.perf_counter() - t_val0) * 1000))
    outcome.artifacts["validation"] = _write_json_artifact(
        run_dir,
        "validation.json",
        ext_val.model_dump(mode="json") if hasattr(ext_val, "model_dump") else {"status": str(ext_val)},
    )
    if ext_val.pysigma_parse_status != ValidationStatusLevel.PASS or ext_val.condition_validation_status != ValidationStatusLevel.PASS:
        outcome.terminal_status = "FAILED"
        outcome.failure_code = "SIGMA_CONFORMANCE_FAILED"
        outcome.failure_message = "; ".join(e.message for e in ext_val.errors)
        _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
        return outcome

    outcome.sigma_yaml = comp.yaml_rule
    outcome.terminal_status = "COMPLETED"
    _finalize_manifest(run_dir, run_id=run_id, outcome=outcome)
    return outcome
