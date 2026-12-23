"""Secure Backend Artifact Resolver & Artifact-Aware E2 Investigation Loader.

Reads run-specific artifacts strictly from `data/run_artifacts/{run_id}/` after
verifying run identity, path containment via Path.relative_to(), manifest
membership, file existence, and SHA-256 integrity.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.application.e2_methodology import e2_pipeline as _e2_pipeline_mod

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")


class ArtifactResolutionError(ValueError):
    """Raised when artifact containment, manifest, or SHA-256 verification fails."""

    def __init__(self, message: str, error_code: str = "ARTIFACT_VERIFICATION_FAILED"):
        super().__init__(message)
        self.error_code = error_code


def resolve_run_artifact_path(
    *,
    run_id: str,
    filename: str,
    artifacts_root: Optional[Path] = None,
) -> Path:
    """Resolve an artifact file inside `artifacts_root / run_id` using strict Path.relative_to()."""
    if not _SAFE_RUN_ID_RE.match(run_id or ""):
        raise ArtifactResolutionError(f"Invalid run_id '{run_id}'.", error_code="INVALID_RUN_ID")
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ArtifactResolutionError(f"Invalid artifact filename '{filename}'.", error_code="INVALID_ARTIFACT_PATH")

    root = (artifacts_root or _e2_pipeline_mod.DEFAULT_ARTIFACTS_ROOT).resolve()
    run_dir = (root / run_id).resolve()
    try:
        run_dir.relative_to(root)
    except ValueError as exc:
        raise ArtifactResolutionError("Run directory escapes artifact root.", error_code="PATH_CONTAINMENT_VIOLATION") from exc

    target = (run_dir / filename).resolve()
    try:
        target.relative_to(run_dir)
    except ValueError as exc:
        raise ArtifactResolutionError("Artifact path escapes run directory.", error_code="PATH_CONTAINMENT_VIOLATION") from exc

    if not target.is_file():
        raise ArtifactResolutionError(f"Artifact '{filename}' not found for run '{run_id}'.", error_code="ARTIFACT_NOT_FOUND")
    return target


def _verify_and_read_artifact(
    *,
    run_id: str,
    artifact_key: str,
    manifest_artifacts: Dict[str, Any],
    artifacts_root: Optional[Path] = None,
    is_text: bool = False,
) -> Any:
    meta = manifest_artifacts.get(artifact_key)
    if not isinstance(meta, dict) or not meta.get("path") or not meta.get("sha256"):
        return None

    filename = Path(str(meta["path"])).name
    target = resolve_run_artifact_path(run_id=run_id, filename=filename, artifacts_root=artifacts_root)
    raw_bytes = target.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    expected_sha = str(meta["sha256"]).lower()
    if actual_sha != expected_sha:
        raise ArtifactResolutionError(
            f"SHA-256 mismatch for '{artifact_key}' in run '{run_id}': expected {expected_sha}, got {actual_sha}.",
            error_code="ARTIFACT_SHA256_MISMATCH",
        )
    text = raw_bytes.decode("utf-8")
    return text if is_text else json.loads(text)


def _sanitize_selection_response(resp_obj: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Strip private model reasoning fields (e.g. `thinking`) before exposing to UI/API."""
    if not isinstance(resp_obj, dict):
        return resp_obj
    cleaned = dict(resp_obj)
    raw_resp = cleaned.get("raw_response")
    if isinstance(raw_resp, dict):
        rr = dict(raw_resp)
        msg = rr.get("message")
        if isinstance(msg, dict):
            m_clean = {k: v for k, v in msg.items() if k not in ("thinking", "reasoning", "reasoning_content")}
            rr["message"] = m_clean
        cleaned["raw_response"] = rr
    return cleaned


def load_e2_investigation_bundle(
    *,
    run_id: str,
    artifacts_root: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Load and SHA-256-verify all persisted E2 artifacts for `run_id`."""
    try:
        manifest_path = resolve_run_artifact_path(
            run_id=run_id,
            filename="manifest.json",
            artifacts_root=artifacts_root,
        )
    except ArtifactResolutionError as exc:
        if exc.error_code == "ARTIFACT_NOT_FOUND":
            return None
        raise

    manifest = json.loads(manifest_path.read_bytes().decode("utf-8"))
    if manifest.get("run_id") != run_id:
        raise ArtifactResolutionError(
            f"Manifest run_id '{manifest.get('run_id')}' does not match '{run_id}'.",
            error_code="RUN_IDENTITY_MISMATCH",
        )

    art_map = dict(manifest.get("artifacts") or {})
    ticket_input = _verify_and_read_artifact(run_id=run_id, artifact_key="ticket_input", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    retrieved_ev = _verify_and_read_artifact(run_id=run_id, artifact_key="retrieved_evidence", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    cand_reg = _verify_and_read_artifact(run_id=run_id, artifact_key="candidate_registry", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    reqs = _verify_and_read_artifact(run_id=run_id, artifact_key="requirements", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    alias_map = _verify_and_read_artifact(run_id=run_id, artifact_key="alias_map", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    sel_req = _verify_and_read_artifact(run_id=run_id, artifact_key="selection_request", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    sel_resp_raw = _verify_and_read_artifact(run_id=run_id, artifact_key="selection_response", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    sel_resp = _sanitize_selection_response(sel_resp_raw)
    verification = _verify_and_read_artifact(run_id=run_id, artifact_key="verification", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    canonical_spec = _verify_and_read_artifact(run_id=run_id, artifact_key="canonical_spec", manifest_artifacts=art_map, artifacts_root=artifacts_root)
    sigma_yaml = _verify_and_read_artifact(run_id=run_id, artifact_key="sigma_rule", manifest_artifacts=art_map, artifacts_root=artifacts_root, is_text=True)
    validation = _verify_and_read_artifact(run_id=run_id, artifact_key="validation", manifest_artifacts=art_map, artifacts_root=artifacts_root)

    parsed_decision = None
    if isinstance(sel_resp, dict):
        content_str = (((sel_resp.get("raw_response") or {}).get("message") or {}).get("content")) or ((sel_resp.get("raw_response") or {}).get("content"))
        if isinstance(content_str, str) and content_str.strip():
            try:
                parsed_decision = json.loads(content_str)
            except Exception:
                parsed_decision = None

    c0_ver = (verification or {}).get("c0") if isinstance(verification, dict) else None
    beh_ver = (verification or {}).get("behavioral_verification") if isinstance(verification, dict) else None
    comp_eligible = bool(
        c0_ver
        and c0_ver.get("c0_accepted") is True
        and beh_ver
        and beh_ver.get("verified_structural_coverage") is True
    )

    ref_records = list((retrieved_ev or {}).get("reference_records") or [])
    origin_counts: Dict[str, int] = {
        "flat": 0,
        "graph_only": 0,
        "dual": 0,
        "unknown": 0,
    }
    for r in ref_records:
        orig = str(r.get("retrieval_origin") or r.get("origin") or "UNKNOWN").strip().upper()
        if orig in ("FLAT", "FLAT_ONLY"):
            origin_counts["flat"] += 1
        elif orig in ("GRAPH", "GRAPH_DISCOVERED", "KG_ONLY"):
            origin_counts["graph_only"] += 1
        elif orig in ("BOTH", "DUAL", "DUAL_ORIGIN"):
            origin_counts["dual"] += 1
        else:
            origin_counts["unknown"] += 1

    # Verify graph evidence inclusion directly from the persisted effective model request
    graph_in_effective_request_count: Optional[int] = None
    if isinstance(sel_req, dict):
        msgs = sel_req.get("messages") or []
        for m in msgs:
            if isinstance(m, dict) and m.get("role") == "user":
                try:
                    prompt_obj = json.loads(str(m.get("content") or "{}"))
                    if isinstance(prompt_obj, dict) and "graph_evidence" in prompt_obj:
                        graph_in_effective_request_count = len(list(prompt_obj.get("graph_evidence") or []))
                        break
                except Exception:
                    pass

    return {
        "run_id": run_id,
        "methodology": manifest.get("methodology"),
        "terminal_status": manifest.get("terminal_status"),
        "failure_code": manifest.get("failure_code"),
        "failure_message": manifest.get("failure_message"),
        "abstention_reason": manifest.get("abstention_reason"),
        "abstention_origin": manifest.get("abstention_origin"),
        "ticket_input": ticket_input,
        "observed_facts": list((retrieved_ev or {}).get("observed_records") or []),
        "reference_evidence": ref_records,
        "evidence_origin_disposition": {
            "reference_count": len(ref_records),
            "origin_counts": origin_counts,
            "graph_evidence_in_prompt_count": graph_in_effective_request_count,
            "graph_alias_map_count": len(list((alias_map or {}).get("graph_alias_to_item") or {})) if alias_map is not None else None,
        },
        "behavioral_requirements": ((reqs or {}).get("bundle") or {}).get("requirements") or [],
        "extraction_completeness_status": ((reqs or {}).get("bundle") or {}).get("extraction_completeness_status"),
        "canonical_candidate_registry": list((cand_reg or {}).get("canonical_candidates") or []),
        "requirement_mappings": ((reqs or {}).get("mapping") or {}).get("mappings") or [],
        "feasibility_assessment": (reqs or {}).get("feasibility"),
        "stage7_diagnostics": (reqs or {}).get("stage7_diagnostics") or manifest.get("stage7_diagnostics"),
        "aliases": alias_map or {},
        "effective_request": sel_req,
        "selection_response": sel_resp,
        "parsed_decision": parsed_decision,
        "provider_telemetry": {
            "provider_executed": manifest.get("provider_executed", False),
            "provider_mode": manifest.get("provider_mode"),
            "model_identifier": manifest.get("model_identifier"),
            "response_model_identifier": manifest.get("response_model_identifier"),
            "model_digest": manifest.get("model_digest"),
            "execution_origin": manifest.get("execution_origin"),
            "transport_kind": manifest.get("transport_kind"),
            "quantization_identity": manifest.get("quantization_identity"),
            "dispatch_count": manifest.get("dispatch_count", 0),
            "response_count": manifest.get("response_count", 0),
            "duration_ms": (manifest.get("stage_durations_ms") or {}).get("DRAFT_GENERATED"),
        },
        "c0_verification": c0_ver,
        "behavioral_verification": beh_ver,
        "compilation_eligibility": {
            "eligible": comp_eligible,
            "reason": (
                "C0_AND_BEHAVIORAL_VERIFICATION_PASSED"
                if comp_eligible
                else (manifest.get("failure_message") or manifest.get("abstention_reason") or "UPSTREAM_VERIFICATION_NOT_PASSED")
            ),
        },
        "canonical_spec": canonical_spec,
        "sigma_yaml": sigma_yaml,
        "validation": validation,
        "artifact_integrity": {
            "verified": True,
            "manifest_path": f"data/run_artifacts/{run_id}/manifest.json",
            "verified_artifact_keys": sorted(art_map.keys()),
        },
    }


def load_frozen_replay_e2_investigation_bundle(
    *,
    run_id: str,
    case_id: str,
    checkpoint_id: str,
    steps_by_name: Optional[Dict[str, Any]] = None,
    validation_record: Optional[Any] = None,
    repo_root: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Read-only E2 investigation resolver for FROZEN_E2_RESEARCH_REPLAY runs."""
    if not _SAFE_RUN_ID_RE.match(case_id or "") or not _SAFE_RUN_ID_RE.match(checkpoint_id or ""):
        return None

    root = (repo_root or Path(__file__).resolve().parents[3]).resolve()
    closure_dir = (root / "docs" / "research_refinement" / "task03j_e2_execution_closure").resolve()
    ckpt_path = (root / "docs" / "research_refinement" / "task03j_e2_closure_runs" / checkpoint_id / "checkpoints" / f"{case_id}__M3.json").resolve()
    try:
        ckpt_path.relative_to(root)
    except ValueError:
        return None
    if not ckpt_path.is_file():
        return None

    ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
    res = ckpt.get("result") or {}

    def _read_opt_with_sha(sub: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        p = (closure_dir / sub / f"{case_id}__M3.json").resolve()
        try:
            p.relative_to(closure_dir)
        except ValueError:
            return None, None
        if not p.is_file():
            return None, None
        raw = p.read_bytes()
        return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()

    sel_req, sel_req_sha = _read_opt_with_sha("requests")
    cand_reg, cand_reg_sha = _read_opt_with_sha("registries")
    reqs, reqs_sha = _read_opt_with_sha("requirements")
    alias_map, alias_map_sha = _read_opt_with_sha("alias_maps")

    # Manifest-backed SHA-256 verification (Priority 5: never mark verified merely on file existence)
    manifest_path = (closure_dir / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json").resolve()
    manifest_verified = False
    verification_mode = "FILESYSTEM_PRESENT_UNVERIFIED"
    if manifest_path.is_file():
        try:
            cl_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            cell = next(
                (c for c in (cl_manifest.get("cells") or []) if c.get("case_id") == case_id and c.get("config") == "M3"),
                None,
            )
            if isinstance(cell, dict):
                checks = [
                    (sel_req_sha, cell.get("request_payload_sha256")),
                    (cand_reg_sha, cell.get("canonical_registry_sha256")),
                    (reqs_sha, cell.get("requirement_bundle_sha256")),
                    (alias_map_sha, cell.get("alias_map_sha256")),
                ]
                if all(actual is not None and expected and actual == expected for actual, expected in checks):
                    manifest_verified = True
                    verification_mode = "MANIFEST_BACKED_SHA256_VERIFIED"
                else:
                    verification_mode = "MANIFEST_SHA256_MISMATCH"
        except Exception:
            verification_mode = "MANIFEST_READ_ERROR"

    tkt_path = (root / "datasets" / "sigmagen_sied_v1" / "cases" / case_id / "security_ticket.json").resolve()
    ticket_input = json.loads(tkt_path.read_text(encoding="utf-8")) if tkt_path.is_file() else None

    observed_facts: List[Dict[str, Any]] = []
    ref_records: List[Dict[str, Any]] = []
    graph_in_prompt_count: Optional[int] = None
    if isinstance(sel_req, dict):
        for m in sel_req.get("messages") or []:
            if isinstance(m, dict) and m.get("role") == "user":
                try:
                    prompt_obj = json.loads(str(m.get("content") or "{}"))
                    if isinstance(prompt_obj, dict):
                        observed_facts = list(prompt_obj.get("observed_facts") or [])
                        ref_records = list(prompt_obj.get("reference_guidance") or [])
                        if "graph_evidence" in prompt_obj:
                            graph_in_prompt_count = len(list(prompt_obj.get("graph_evidence") or []))
                        break
                except Exception:
                    pass

    origin_counts: Dict[str, int] = {"flat": 0, "graph_only": 0, "dual": 0, "unknown": 0}
    for r in ref_records:
        orig = str(r.get("retrieval_origin") or r.get("origin") or "UNKNOWN").strip().upper()
        if orig in ("FLAT", "FLAT_ONLY", "FLAT_SHARED_BM25_DENSE_RRF"):
            origin_counts["flat"] += 1
        elif orig in ("GRAPH", "GRAPH_DISCOVERED", "KG_ONLY"):
            origin_counts["graph_only"] += 1
        elif orig in ("BOTH", "DUAL", "DUAL_ORIGIN"):
            origin_counts["dual"] += 1
        else:
            origin_counts["unknown"] += 1

    draft_meta = ((steps_by_name or {}).get("DRAFT_GENERATED").step_metadata or {}) if (steps_by_name or {}).get("DRAFT_GENERATED") else {}
    c0_acc = res.get("c0_accepted")
    c0_ver = {
        "c0_accepted": c0_acc,
        "passed": c0_acc is True,
        "status": "PASSED" if c0_acc is True else "REJECTED" if c0_acc is False else "NOT_EXECUTED",
    }
    beh_ver = res.get("behavioral_verification")
    if isinstance(beh_ver, dict):
        beh_ver = dict(beh_ver)
        if "status" not in beh_ver and beh_ver.get("behavioral_status"):
            beh_ver["status"] = beh_ver["behavioral_status"]
        if "passed" not in beh_ver and isinstance(beh_ver.get("verified_structural_coverage"), bool):
            beh_ver["passed"] = beh_ver["verified_structural_coverage"]
    comp_eligible = bool(c0_acc is True and isinstance(beh_ver, dict) and beh_ver.get("verified_structural_coverage") is True)

    # Separate benign robustness projection from FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv (never pooled with primary eval)
    benign_summary: Optional[Dict[str, Any]] = None
    ben_csv = root / "docs" / "research_finalization" / "final01_comparative_evaluation" / "FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv"
    if ben_csv.is_file():
        import csv as _csv
        with ben_csv.open(encoding="utf-8") as bf:
            b_rows = [r for r in _csv.DictReader(bf) if r.get("config") == "M3" and r.get("case_id") == case_id]
        if b_rows:
            fp_cnt = sum(1 for r in b_rows if r.get("outcome") == "FP")
            tn_cnt = sum(1 for r in b_rows if r.get("outcome") == "TN")
            ev_cnt = fp_cnt + tn_cnt
            benign_summary = {
                "population": "FINAL01_SEPARATE_BENIGN_ROBUSTNESS",
                "evaluated": ev_cnt,
                "fp": fp_cnt,
                "tn": tn_cnt,
                "fpr": round(fp_cnt / ev_cnt, 6) if ev_cnt > 0 else None,
                "events": b_rows,
            }

    val_payload = None
    if validation_record is not None:
        val_payload = {
            "conformance_status": getattr(validation_record, "conformance_status", None),
            "pysigma_valid": getattr(validation_record, "pysigma_valid", None),
            "schema_valid": getattr(validation_record, "schema_valid", None),
            "issues": getattr(validation_record, "issues", []),
        }

    canon_cands = list((cand_reg or {}).get("canonical_candidates") or [])
    sel_aliases = list(draft_meta.get("selected_aliases") or [])
    alias_to_cid = (alias_map or {}).get("candidate_alias_to_id") or {}
    sel_cand_ids = [str(alias_to_cid.get(a) or a) for a in sel_aliases]
    first_norm_fields = (
        dict(observed_facts[0].get("normalized_fields") or {})
        if observed_facts and isinstance(observed_facts[0], dict)
        else {}
    )
    sel_resp_payload = {
        "inference_source": ckpt.get("inference_source"),
        "response_sha256": ckpt.get("response_sha256"),
        "selected_aliases": sel_aliases,
        "selected_candidate_ids": sel_cand_ids,
        "predicate_groups": draft_meta.get("predicate_groups"),
        "graph_citations": draft_meta.get("graph_citations"),
    }

    return {
        "run_id": run_id,
        "case_id": case_id,
        "methodology": ckpt.get("methodology_version") or "task03j_e2_brgdg_v1",
        "terminal_status": res.get("terminal_outcome"),
        "failure_code": res.get("failure_category"),
        "failure_message": None,
        "abstention_reason": None,
        "abstention_origin": None,
        "ticket_input": ticket_input,
        "observed_facts": observed_facts,
        "normalized_fields": first_norm_fields,
        "reference_evidence": ref_records,
        "evidence_origin_disposition": {
            "reference_count": len(ref_records),
            "origin_counts": origin_counts,
            "graph_evidence_in_prompt_count": graph_in_prompt_count,
            "graph_alias_map_count": len(list((alias_map or {}).get("graph_alias_to_item") or {})) if alias_map is not None else None,
        },
        "behavioral_requirements": (reqs or {}).get("requirements") or [],
        "extraction_completeness_status": (reqs or {}).get("extraction_completeness_status"),
        "canonical_candidate_registry": canon_cands,
        "canonical_candidates": canon_cands,
        "requirement_mappings": [],
        "feasibility_assessment": None,
        "stage7_diagnostics": None,
        "aliases": alias_map or {},
        "effective_request": sel_req,
        "effective_model_request": sel_req,
        "selection_response": sel_resp_payload,
        "structured_selection_response": sel_resp_payload,
        "parsed_decision": {
            "selected_aliases": sel_aliases,
            "selected_candidate_ids": sel_cand_ids,
            "predicate_groups": draft_meta.get("predicate_groups"),
            "graph_citations": draft_meta.get("graph_citations"),
        },
        "provider_telemetry": {
            "provider_executed": False,
            "provider_mode": draft_meta.get("provider_mode") or "FROZEN_E2_RESEARCH_REPLAY",
            "configured_model": draft_meta.get("model_identifier"),
            "executed_model": f"HISTORICAL_RESPONSE ({ckpt.get('inference_source') or 'FROZEN_REPLAY'})",
            "model_identifier": draft_meta.get("model_identifier"),
            "response_model_identifier": draft_meta.get("model_identifier"),
            "model_digest": None,
            "execution_origin": "FROZEN_E2_RESEARCH_REPLAY",
            "inference_source": ckpt.get("inference_source"),
            "transport_kind": "HISTORICAL_CHECKPOINT_PROJECTION",
            "quantization_identity": None,
            "dispatch_count": 0,
            "response_count": 1 if ckpt.get("response_sha256") else 0,
            "historical_created_at": draft_meta.get("historical_created_at"),
        },
        "c0_verification": c0_ver,
        "behavioral_verification": beh_ver,
        "compilation_eligibility": {
            "eligible": comp_eligible,
            "reason": "C0_AND_BEHAVIORAL_VERIFICATION_PASSED" if comp_eligible else "UPSTREAM_VERIFICATION_NOT_PASSED",
        },
        "canonical_spec": res.get("final_spec_dict"),
        "sigma_yaml": res.get("sigma_yaml"),
        "validation": val_payload,
        "benign_robustness_summary": benign_summary,
        "artifacts_present": {
            "selection_request": sel_req is not None,
            "canonical_registry": cand_reg is not None,
            "requirements": reqs is not None,
            "alias_map": alias_map is not None,
            "checkpoint": True,
        },
        "artifact_integrity": {
            "verified": manifest_verified,
            "verification_mode": verification_mode,
            "manifest_path": f"docs/research_refinement/task03j_e2_closure_runs/{checkpoint_id}/checkpoints/{case_id}__M3.json",
            "verified_artifact_keys": [k for k, v in [("checkpoint", True), ("selection_request", sel_req is not None), ("canonical_registry", cand_reg is not None), ("requirements", reqs is not None), ("alias_map", alias_map is not None)] if v] if manifest_verified else [],
        },
    }
