"""AW09-WP02A.4-B2 — V3 Offline Deterministic Revision & Downstream Verification Runner.

- Reads the authoritative V3 historical SQLite database in strict read-only mode (?mode=ro).
- Reconstructs exact original draft and validation context from persisted V3 evidence.
- Executes baseline DetectionSpecValidator re-validation, R1_SINGLE_REVISION (ControlledDeterministicRepairEngine),
  full semantic re-verification, and conditional Sigma compilation + ExternalSigmaValidator + SplunkBackendAdapter.
- Zero external LLM calls, zero .env access, zero production edits, zero historical DB writes.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import sys
import tempfile
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[6]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

OUT_DIR = Path(__file__).resolve().parent
HIST10_MANIFEST_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_strict_schema_v3_live_review/HISTORICAL_EVIDENCE_INTEGRITY_MANIFEST.json"
)
R2_RUNNER_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py"
)

V3_RUN_ID = "29280990-997a-4756-85dd-c22045df030b"
V3_INVOCATION_ID = "cd6f50cc-35a9-4b8d-9852-ef8088403f68"
V3_PROVIDER_REQ_ID = "req_01m8ztv7rwedqa5syhx779jv97"
V3_FINGERPRINT = "50e5744917e22ad48d836ca03e8b0b4a6e0a3048e333d65fc37dd6be7f41bfe8"
V3_DB_PATH = Path(
    r"C:\Users\Legion\AppData\Local\Temp\wp02a4_b2_strict_schema_v3_live_stage\run_20261204T061101Z_5223f1b3\pilot_app.db"
)


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _load_r2_helpers():
    spec = importlib.util.spec_from_file_location("run_wp02a4_b2_pilot_r2", R2_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _verify_ten_historical_files() -> Dict[str, Any]:
    if not HIST10_MANIFEST_PATH.exists():
        return {"ok": False, "matched": 0, "total": 0, "mismatches": ["missing_hist10_manifest"]}
    manifest = json.loads(HIST10_MANIFEST_PATH.read_text(encoding="utf-8"))
    matched = 0
    total = 0
    mismatches: List[str] = []
    for group, entries in (manifest.get("preserved_live_evidence_sets") or {}).items():
        for fname, info in entries.items():
            total += 1
            p = Path(info["path"])
            if not p.exists():
                mismatches.append(f"{group}/{fname}:missing")
                continue
            raw = p.read_bytes()
            if len(raw) != info["bytes"] or hashlib.sha256(raw).hexdigest() != info["sha256"]:
                mismatches.append(f"{group}/{fname}:hash_or_size_mismatch")
            else:
                matched += 1
    return {"ok": (total == 10 and matched == 10 and not mismatches), "matched": matched, "total": total, "mismatches": mismatches}


def _extract_c1_to_c10_map(applied_constraints: List[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    by_prefix = {}
    for c in applied_constraints or []:
        cid = str(c.get("constraint_id") or "")
        prefix = cid.split("_", 1)[0]
        by_prefix[prefix] = c
    for idx in range(1, 11):
        key = f"C{idx}"
        if key in by_prefix:
            out[key] = {
                "constraint_id": by_prefix[key].get("constraint_id"),
                "name": by_prefix[key].get("name"),
                "status": by_prefix[key].get("status"),
                "reason": by_prefix[key].get("reason"),
                "failure_type": by_prefix[key].get("failure_type"),
            }
        else:
            out[key] = {"constraint_id": f"{key}_NOT_RECORDED", "status": "NOT_RECORDED"}
    return out


def _structural_diff(orig: Dict[str, Any], rev: Dict[str, Any]) -> Dict[str, Any]:
    changes: List[Dict[str, Any]] = []
    all_keys = sorted(set(orig.keys()) | set(rev.keys()))
    for k in all_keys:
        if orig.get(k) != rev.get(k):
            changes.append({"field": k, "before": orig.get(k), "after": rev.get(k)})
    return {"changed_field_count": len(changes), "changes": changes}


def run_offline_revision_pipeline(*, staging_db_dir: Optional[Path] = None, write_deliverables: bool = True) -> Dict[str, Any]:
    r2 = _load_r2_helpers()
    pre_pm = r2._verify_protected_manifest()
    if not pre_pm["ok"]:
        raise RuntimeError("Protected manifest failed pre-execution verification.")
    pre_hist = _verify_ten_historical_files()
    if not pre_hist["ok"]:
        raise RuntimeError(f"10-file historical integrity failed pre-execution: {pre_hist}")

    # 1. Read-only extraction from historical V3 DB
    conn = sqlite3.connect(f"file:///{V3_DB_PATH.as_posix()}?mode=ro", uri=True)
    cur = conn.cursor()
    cur.execute(
        "SELECT id, ticket_id, status, current_stage, error_code FROM generation_runs WHERE id=?",
        (V3_RUN_ID,),
    )
    run_row = cur.fetchone()
    if run_row is None:
        conn.close()
        raise RuntimeError(f"CONTEXT_RECONSTRUCTION_INCOMPLETE: missing generation_run {V3_RUN_ID}")

    cur.execute(
        "SELECT stage_name, step_metadata FROM generation_steps WHERE generation_run_id=? ORDER BY step_order",
        (V3_RUN_ID,),
    )
    steps = {st: (json.loads(m) if isinstance(m, str) else m) for st, m in cur.fetchall()}

    cur.execute(
        "SELECT id, bundle_id, summary_json FROM evidence_snapshots WHERE generation_run_id=?",
        (V3_RUN_ID,),
    )
    snap_row = cur.fetchone()
    conn.close()

    if snap_row is None or "DRAFT_GENERATED" not in steps or "SPEC_VERIFIED" not in steps:
        raise RuntimeError("CONTEXT_RECONSTRUCTION_INCOMPLETE: missing snapshot or step records")

    snap_id, bundle_id, snap_summary_raw = snap_row
    snap_summary = json.loads(snap_summary_raw) if isinstance(snap_summary_raw, str) else (snap_summary_raw or {})
    draft_meta = steps["DRAFT_GENERATED"]
    spec_meta = steps["SPEC_VERIFIED"]

    raw_draft_dict = draft_meta.get("draft")
    user_prompt_text = draft_meta.get("persisted_user_prompt_text") or ""
    if not isinstance(raw_draft_dict, dict) or "<UNTRUSTED_SECURITY_DATA>" not in user_prompt_text:
        raise RuntimeError("CONTEXT_RECONSTRUCTION_INCOMPLETE: missing draft or persisted prompt block")

    user_prompt_sha256 = hashlib.sha256(user_prompt_text.encode("utf-8")).hexdigest()
    if user_prompt_sha256 != draft_meta.get("user_prompt_sha256"):
        raise RuntimeError("CONTEXT_RECONSTRUCTION_INCOMPLETE: persisted user prompt SHA-256 mismatch")

    start_idx = user_prompt_text.index("<UNTRUSTED_SECURITY_DATA>") + len("<UNTRUSTED_SECURITY_DATA>")
    end_idx = user_prompt_text.index("</UNTRUSTED_SECURITY_DATA>")
    prompt_ctx_json = json.loads(user_prompt_text[start_idx:end_idx].strip())

    # 2. Reconstruct exact DetectionGenerationContext & DetectionSpecification
    from backend.detection_spec.context_models import (
        ContextEvidenceItem,
        ContextTicketSummary,
        DetectionGenerationContext,
    )
    from backend.detection_spec.detection_spec_models import (
        DetectionSpecification,
        LLMDetectionSpecificationDraft,
    )
    from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
    from backend.detection_spec.draft_revision import (
        ControlledDeterministicRepairEngine,
        RevisionOrchestrator,
        draft_sha256,
        spec_to_draft_dict,
    )

    ev_lineage = (spec_meta.get("evidence_lineage") or {}).get("by_evidence_id") or {}
    ev_items: List[ContextEvidenceItem] = []
    for item in prompt_ctx_json.get("evidence_items", []):
        eid = item["evidence_id"]
        lin = ev_lineage.get(eid) or {}
        origin_map = {"FLAT_ONLY": "FLAT", "KG_ONLY": "GRAPH_DISCOVERED", "DUAL_ORIGIN": "DUAL"}
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=eid,
                evidence_role=item.get("evidence_role"),
                evidence_type=item.get("evidence_type") or "EvidenceType.DETECTION",
                source=item.get("source") or "EvidenceSource.MITRE_ATTACK",
                normalized_value=item.get("normalized_value"),
                raw_value=item.get("raw_value"),
                context=item.get("context"),
                source_family=item.get("source_family"),
                correlation_group_id=item.get("correlation_group_id"),
                representation_count=int(item.get("representation_count") or 1),
                multi_representation_possible=bool(item.get("multi_representation_possible")),
                candidate_origin=origin_map.get(lin.get("origin", ""), "FLAT"),
            )
        )

    ticket_summary = ContextTicketSummary.model_validate(prompt_ctx_json["ticket"])
    reconstructed_ctx = DetectionGenerationContext(
        ticket=ticket_summary,
        grounded_attacks=list(prompt_ctx_json.get("grounded_attacks") or []),
        grounded_entities=list(prompt_ctx_json.get("grounded_entities") or []),
        evidence_bundle_summary={
            "bundle_id": bundle_id,
            "evidence_snapshot_id": snap_id,
            "retrieved_count": snap_summary.get("retrieved_count"),
            "fusion_supporting_evidence_count": snap_summary.get("fusion_supporting_evidence_count"),
        },
        evidence_items=ev_items,
        detection_context=deepcopy(prompt_ctx_json.get("detection_context") or {}),
        generation_constraints=list(prompt_ctx_json.get("generation_constraints") or []),
        context_provenance={
            "reconstructed_from": "V3_PERSISTED_EVIDENCE",
            "source_generation_run_id": V3_RUN_ID,
            "source_context_fingerprint": draft_meta.get("context_fingerprint"),
            "persisted_user_prompt_sha256": user_prompt_sha256,
        },
    )

    draft_obj = LLMDetectionSpecificationDraft.model_validate(raw_draft_dict)
    original_spec = DetectionSpecification.from_draft(
        draft=draft_obj,
        ticket_id=ticket_summary.ticket_id,
        evidence_bundle_id=bundle_id,
        spec_version="1.0",
    )
    orig_draft_dict = spec_to_draft_dict(original_spec)
    orig_draft_hash = draft_sha256(original_spec)
    reconstructed_ctx_hash = _sha256_json(reconstructed_ctx.model_dump(mode="json"))

    # 3. Baseline Re-validation (historical unaligned C6 contract replay)
    validator = DetectionSpecValidator(condition_contract_version="historical_unaligned")
    base_status, base_messages, base_conf = validator.validate(deepcopy(original_spec), reconstructed_ctx)
    baseline_result = {
        "source_generation_run_id": V3_RUN_ID,
        "historical_validation_status": spec_meta.get("validation_status"),
        "historical_validated_confidence": spec_meta.get("validated_confidence"),
        "historical_reasons": spec_meta.get("public_validation_reasons"),
        "revalidated_status": base_status.value,
        "revalidated_confidence": base_conf,
        "revalidated_messages": list(base_messages),
        "matches_historical_status": base_status.value == spec_meta.get("validation_status"),
        "matches_historical_messages": list(base_messages) == list(spec_meta.get("public_validation_reasons") or []),
        "constraints_c1_to_c10": _extract_c1_to_c10_map(getattr(validator, "last_applied_constraints", [])),
    }
    if not baseline_result["matches_historical_status"]:
        raise RuntimeError("Baseline revalidation discrepancy with historical Stage 9 result!")

    # 4. Execute R1 Deterministic Revision (0 LLM calls)
    initial_validation = {
        "status": base_status.value,
        "messages": list(base_messages),
        "confidence": base_conf,
        "field_decisions": list(getattr(validator, "last_field_decisions", [])),
        "applied_constraints": list(getattr(validator, "last_applied_constraints", [])),
    }
    orch = RevisionOrchestrator(
        "R1_SINGLE_REVISION",
        ControlledDeterministicRepairEngine(),
        validator_cls=lambda: DetectionSpecValidator(condition_contract_version="historical_unaligned"),
    )
    rev_out = orch.run(
        deepcopy(original_spec),
        reconstructed_ctx,
        initial_validation,
        run_id=f"offline-rev-{V3_RUN_ID}",
        ticket_ref=ticket_summary.ticket_id,
    )

    # Verify original_spec immutability
    if draft_sha256(original_spec) != orig_draft_hash:
        raise RuntimeError("Original draft was mutated during revision!")

    revised_spec = rev_out["final_spec"]
    revised_draft_dict = spec_to_draft_dict(revised_spec) if revised_spec is not None else None
    revised_draft_hash = draft_sha256(revised_spec) if revised_spec is not None else None
    structural_diff = _structural_diff(orig_draft_dict, revised_draft_dict) if revised_draft_dict is not None else {}

    # Verify preservation invariants
    preserved_invariants = {}
    if revised_draft_dict is not None:
        preserved_invariants = {
            "detection_objective_preserved": orig_draft_dict["detection_objective"] == revised_draft_dict["detection_objective"],
            "log_source_preserved": orig_draft_dict["log_source"] == revised_draft_dict["log_source"],
            "selection_conditions_preserved": orig_draft_dict["selection_conditions"] == revised_draft_dict["selection_conditions"],
            "filters_preserved": orig_draft_dict["filters"] == revised_draft_dict["filters"],
            "condition_preserved": orig_draft_dict["condition"] == revised_draft_dict["condition"],
            "grounded_evidence_ids_preserved": orig_draft_dict["evidence_ids"] == revised_draft_dict["evidence_ids"],
            "ticket_id_preserved": original_spec.ticket_id == revised_spec.ticket_id,
            "evidence_bundle_id_preserved": original_spec.evidence_bundle_id == revised_spec.evidence_bundle_id,
        }

    # 5. Full Semantic Re-verification on Revised Draft
    post_status, post_messages, post_conf = validator.validate(deepcopy(revised_spec), reconstructed_ctx)
    post_validation_result = {
        "validation_status": post_status.value,
        "validated_confidence": post_conf,
        "validation_messages": list(post_messages),
        "constraints_c1_to_c10": _extract_c1_to_c10_map(getattr(validator, "last_applied_constraints", [])),
    }

    # 6. Conditional Downstream Verification (only if genuinely VERIFIED)
    downstream: Dict[str, Any] = {
        "semantic_validation_status": post_status.value,
        "compilation_status": "SKIPPED_NOT_VERIFIED",
        "rule_conformance_status": "SKIPPED_NOT_VERIFIED",
        "splunk_translation_status": "SKIPPED_NOT_VERIFIED",
        "generated_rule_sha256": None,
        "sigma_yaml": None,
        "splunk_result": None,
    }
    if post_status.value == "VERIFIED" and revised_spec is not None:
        from backend.rule_backend.splunk_backend_adapter import SplunkBackendAdapter
        from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
        from backend.rule_validation.external_sigma_validator import ExternalSigmaValidator

        verified_spec = revised_spec.model_copy(
            update={
                "validation_status": post_status,
                "validation_messages": list(post_messages),
                "validated_confidence": float(post_conf),
            }
        )
        comp_res = DeterministicSigmaCompiler().compile(verified_spec, context=reconstructed_ctx)
        if comp_res.rule and comp_res.yaml_rule is not None:
            rule_sha = hashlib.sha256(comp_res.yaml_rule.encode("utf-8")).hexdigest()
            downstream["compilation_status"] = "SUCCEEDED"
            downstream["generated_rule_sha256"] = rule_sha
            downstream["rule_id"] = comp_res.rule.id
            downstream["compiler_version"] = getattr(comp_res.manifest, "compiler_version", "v1.0.0-deterministic") if comp_res.manifest else "v1.0.0-deterministic"
            downstream["sigma_yaml"] = comp_res.yaml_rule

            val_res = ExternalSigmaValidator().validate_yaml(comp_res.yaml_rule)
            conformance = getattr(val_res.conformance_status, "value", str(val_res.conformance_status))
            downstream["rule_conformance_status"] = conformance
            downstream["parser_status"] = getattr(val_res.pysigma_parse_status, "value", str(val_res.pysigma_parse_status))
            downstream["schema_status"] = getattr(val_res.schema_validation_status, "value", str(val_res.schema_validation_status))
            downstream["validator_errors"] = list(val_res.errors or [])
            downstream["validator_warnings"] = list(val_res.warnings or [])

            splunk_adapter = SplunkBackendAdapter(default_pipeline="sysmon")
            splunk_res = splunk_adapter.translate(comp_res.yaml_rule, pipeline_name="sysmon")
            downstream["splunk_translation_status"] = getattr(splunk_res.conversion_status, "value", str(splunk_res.conversion_status))
            downstream["splunk_result"] = splunk_res.model_dump(mode="json")
        else:
            downstream["compilation_status"] = "FAILED"
            downstream["compilation_issues"] = [str(i) for i in (comp_res.issues or [])]

    # 7. Persist revision attempt in isolated staging DB (never historical DB)
    staging_root = staging_db_dir or Path(tempfile.mkdtemp(prefix="wp02a4_b2_v3_rev_stage_"))
    staging_root.mkdir(parents=True, exist_ok=True)
    staging_db = staging_root / "offline_revision_staging.db"
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.persistence.database import Base
    from backend.persistence.repositories import RevisionAttemptRepository

    engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    sess = sessionmaker(bind=engine)()
    try:
        if rev_out["attempts"]:
            RevisionAttemptRepository(sess).add_session_attempts(rev_out["attempts"])
        sess.commit()
    finally:
        sess.close()
        engine.dispose()

    # 8. Post-execution integrity checks
    post_pm = r2._verify_protected_manifest()
    post_hist = _verify_ten_historical_files()
    if not post_pm["ok"] or not post_hist["ok"]:
        raise RuntimeError("Post-execution integrity verification failed!")

    stop_gate = (
        "AW09_WP02A4_B2_V3_OFFLINE_REVISION_VERIFIED_READY_FOR_REVIEW"
        if (
            post_status.value == "VERIFIED"
            and downstream["compilation_status"] == "SUCCEEDED"
            and downstream["rule_conformance_status"] == "CONFORMANCE_VERIFIED"
        )
        else "AW09_WP02A4_B2_V3_OFFLINE_REVISION_NOT_VERIFIED"
    )

    summary = {
        "evidence_scope": "INTEGRATION_DIAGNOSTIC_ONLY",
        "execution_mode": "OFFLINE_DETERMINISTIC_REVISION_OF_EXTERNAL_DRAFT",
        "source_external_execution_verified": True,
        "additional_external_llm_calls": 0,
        "additional_llm_repair_attempts": 0,
        "scientific_cohort_eligible": False,
        "stop_gate": stop_gate,
        "source_lineage": {
            "generation_run_id": V3_RUN_ID,
            "invocation_id": V3_INVOCATION_ID,
            "provider_request_id": V3_PROVIDER_REQ_ID,
            "request_fingerprint_sha256": V3_FINGERPRINT,
            "original_workflow_status": run_row[2],
            "original_validation_status": spec_meta.get("validation_status"),
        },
        "original_draft_sha256": orig_draft_hash,
        "revised_draft_sha256": revised_draft_hash,
        "reconstructed_context_sha256": reconstructed_ctx_hash,
        "baseline_revalidation": baseline_result,
        "revision_summary": {
            "policy": rev_out["policy"],
            "revision_session_id": rev_out["revision_session_id"],
            "attempt_count": len(rev_out["attempts"]),
            "attempts": rev_out["attempts"],
            "stop_reason": rev_out["stop_reason"],
            "final_status": rev_out["final_status"],
            "final_verified": rev_out["final_verified"],
        },
        "structural_diff": structural_diff,
        "preserved_invariants": preserved_invariants,
        "post_revision_validation": post_validation_result,
        "downstream": {k: v for k, v in downstream.items() if k not in ("sigma_yaml", "splunk_result")},
        "isolated_staging_db": str(staging_db),
        "protected_manifest_ok": post_pm["ok"],
        "protected_matched": f"{post_pm['matched']}/{post_pm['total']}",
        "historical_evidence_ok": post_hist["ok"],
        "historical_evidence_matched": f"{post_hist['matched']}/{post_hist['total']}",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    if write_deliverables:
        (OUT_DIR / "ORIGINAL_SPEC_SANITIZED.json").write_text(json.dumps(orig_draft_dict, indent=2), encoding="utf-8")
        (OUT_DIR / "RECONSTRUCTED_CONTEXT_MANIFEST.json").write_text(
            json.dumps(
                {
                    "generation_run_id": V3_RUN_ID,
                    "bundle_id": bundle_id,
                    "evidence_snapshot_id": snap_id,
                    "ticket_id": ticket_summary.ticket_id,
                    "persisted_user_prompt_sha256": user_prompt_sha256,
                    "source_context_fingerprint": draft_meta.get("context_fingerprint"),
                    "reconstructed_context_sha256": reconstructed_ctx_hash,
                    "evidence_item_ids": [e.evidence_id for e in ev_items],
                    "grounded_attacks": reconstructed_ctx.grounded_attacks,
                    "detection_context": reconstructed_ctx.detection_context,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (OUT_DIR / "BASELINE_REVALIDATION_RESULT.json").write_text(json.dumps(baseline_result, indent=2), encoding="utf-8")
        (OUT_DIR / "DETERMINISTIC_REVISION_RESULT.json").write_text(
            json.dumps(summary["revision_summary"], indent=2), encoding="utf-8"
        )
        (OUT_DIR / "REVISED_SPEC_SANITIZED.json").write_text(
            json.dumps(revised_draft_dict, indent=2), encoding="utf-8"
        )
        (OUT_DIR / "REVISION_STRUCTURAL_DIFF.json").write_text(json.dumps(structural_diff, indent=2), encoding="utf-8")
        (OUT_DIR / "POST_REVISION_VALIDATION_RESULT.json").write_text(
            json.dumps(post_validation_result, indent=2), encoding="utf-8"
        )
        if downstream.get("sigma_yaml"):
            (OUT_DIR / "REVISED_SIGMA_RULE.yml").write_text(downstream["sigma_yaml"], encoding="utf-8")
        if downstream.get("splunk_result"):
            (OUT_DIR / "REVISED_SPLUNK_TRANSLATION.json").write_text(
                json.dumps(downstream["splunk_result"], indent=2), encoding="utf-8"
            )

    return summary


if __name__ == "__main__":
    res = run_offline_revision_pipeline(write_deliverables=True)
    print(json.dumps(res, indent=2))
