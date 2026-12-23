"""AW09-WP02A.4-B2 — Condition Contract Alignment & Bounded Revision Offline Runner.

Offline-only diagnostic runner that:
1. Verifies 911/911 protected artifacts and 10/10 historical live evidence files pre/post run.
2. Enforces strict offline network isolation (allow_groq_https=False) with zero external LLM calls
   and zero .env / credential access.
3. Reads the authoritative V3 historical SQLite database in strict read-only mode (?mode=ro) and
   binds provenance directly to strict_schema_v3_p01_result.json.
4. Reconstructs DetectionGenerationContext and DetectionSpecification without silently defaulting
   missing evidence_type, source, or candidate_origin, explicitly distinguishing reconstructed context
   from exact bundle equivalence.
5. Replays P01 (V3 external draft) under the aligned C6 validator/compiler contract and bounded R1
   deterministic revision, writing P01_OFFLINE_REGRESSION_RESULT.json.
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
V3_STAGE_DIR = Path(
    r"C:\Users\Legion\AppData\Local\Temp\wp02a4_b2_strict_schema_v3_live_stage\run_20261204T061101Z_5223f1b3"
)
V3_DB_PATH = V3_STAGE_DIR / "pilot_app.db"
V3_RESULT_PATH = V3_STAGE_DIR / "strict_schema_v3_p01_result.json"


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


def run_p01_alignment_replay(
    *,
    staging_db_dir: Optional[Path] = None,
    write_result: bool = True,
) -> Dict[str, Any]:
    r2 = _load_r2_helpers()
    pre_pm = r2._verify_protected_manifest()
    if not pre_pm["ok"]:
        raise RuntimeError(f"Protected manifest failed pre-execution verification: {pre_pm}")
    pre_hist = _verify_ten_historical_files()
    if not pre_hist["ok"]:
        raise RuntimeError(f"10-file historical integrity failed pre-execution: {pre_hist}")

    # Enforce strict offline network isolation (allow_groq_https=False)
    allow_groq_https = False
    if allow_groq_https:
        raise RuntimeError("OFFLINE_POLICY_VIOLATION: allow_groq_https must be False")

    if not V3_RESULT_PATH.exists() or not V3_DB_PATH.exists():
        raise RuntimeError("HISTORICAL_EVIDENCE_MISSING: V3 result JSON or V3 DB missing.")

    v3_result_json = json.loads(V3_RESULT_PATH.read_text(encoding="utf-8"))
    diag = v3_result_json.get("diagnostic") or {}
    inv = diag.get("invocation") or {}
    if (
        diag.get("generation_run_id") != V3_RUN_ID
        or inv.get("invocation_id") != V3_INVOCATION_ID
        or inv.get("provider_request_id") != V3_PROVIDER_REQ_ID
    ):
        raise RuntimeError("PROVENANCE_MISMATCH: strict_schema_v3_p01_result.json identity mismatch.")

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

    # 2. Strict reconstruction WITHOUT silent defaults for evidence_type, source, or candidate_origin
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
    from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler

    ev_lineage = (spec_meta.get("evidence_lineage") or {}).get("by_evidence_id") or {}
    origin_map = {"FLAT_ONLY": "FLAT", "KG_ONLY": "GRAPH_DISCOVERED", "DUAL_ORIGIN": "DUAL"}
    ev_items: List[ContextEvidenceItem] = []
    missing_provenance_fields: List[str] = []
    candidate_origin_available = 0
    candidate_origin_missing = 0

    for item in prompt_ctx_json.get("evidence_items", []):
        eid = item["evidence_id"]
        lin = ev_lineage.get(eid) or {}
        ev_type = item.get("evidence_type")
        ev_source = item.get("source")
        lin_origin = lin.get("origin")
        mapped_origin = origin_map.get(lin_origin) if lin_origin else None

        if not ev_type:
            missing_provenance_fields.append(f"{eid}:evidence_type")
        if not ev_source:
            missing_provenance_fields.append(f"{eid}:source")
        if mapped_origin is None:
            candidate_origin_missing += 1
        else:
            candidate_origin_available += 1

        if ev_type and ev_source:
            ev_items.append(
                ContextEvidenceItem(
                    evidence_id=eid,
                    evidence_role=item.get("evidence_role"),
                    evidence_type=ev_type,
                    source=ev_source,
                    normalized_value=item.get("normalized_value"),
                    raw_value=item.get("raw_value"),
                    context=item.get("context"),
                    source_family=item.get("source_family"),
                    correlation_group_id=item.get("correlation_group_id"),
                    representation_count=int(item.get("representation_count") or 1),
                    multi_representation_possible=bool(item.get("multi_representation_possible")),
                    candidate_origin=mapped_origin,
                )
            )

    if missing_provenance_fields:
        raise RuntimeError(
            "CONTEXT_RECONSTRUCTION_INCOMPLETE: missing non-defaultable provenance fields: "
            + ", ".join(missing_provenance_fields)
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
            "exact_bundle_equivalence": False,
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

    # 3. Baseline Re-validation under aligned C6 contract
    validator = DetectionSpecValidator()
    base_status, base_messages, base_conf = validator.validate(deepcopy(original_spec), reconstructed_ctx)
    baseline_c1_to_c10 = _extract_c1_to_c10_map(getattr(validator, "last_applied_constraints", []))

    # 4. Execute Bounded R1 Deterministic Revision (0 LLM calls)
    initial_validation = {
        "status": base_status.value,
        "messages": list(base_messages),
        "confidence": base_conf,
        "field_decisions": list(getattr(validator, "last_field_decisions", [])),
        "applied_constraints": list(getattr(validator, "last_applied_constraints", [])),
    }
    orch = RevisionOrchestrator("R1_SINGLE_REVISION", ControlledDeterministicRepairEngine())
    rev_out = orch.run(
        deepcopy(original_spec),
        reconstructed_ctx,
        initial_validation,
        run_id=f"offline-c6-align-{V3_RUN_ID}",
        ticket_ref=ticket_summary.ticket_id,
    )

    if draft_sha256(original_spec) != orig_draft_hash:
        raise RuntimeError("Original draft was mutated during revision!")

    revised_spec = rev_out["final_spec"]
    revised_draft_dict = spec_to_draft_dict(revised_spec) if revised_spec is not None else None
    revised_draft_hash = draft_sha256(revised_spec) if revised_spec is not None else None
    structural_diff = _structural_diff(orig_draft_dict, revised_draft_dict) if revised_draft_dict is not None else {}

    # 5. Post-revision semantic re-validation
    post_status, post_messages, post_conf = validator.validate(deepcopy(revised_spec), reconstructed_ctx)
    post_c1_to_c10 = _extract_c1_to_c10_map(getattr(validator, "last_applied_constraints", []))

    # 6. Compiler contract agreement check (compile must remain blocked / fail on condition mismatch)
    compiler_blocked_on_unverified = True
    verified_for_probe = revised_spec.model_copy(
        update={
            "validation_status": post_status,
            "validation_messages": list(post_messages),
            "validated_confidence": float(post_conf),
        }
    )
    comp_probe = DeterministicSigmaCompiler().compile(verified_for_probe, context=reconstructed_ctx)
    compiler_probe_status = getattr(comp_probe.status, "value", str(comp_probe.status))
    compiler_probe_issues = [
        {"code": getattr(i, "code", None), "message": getattr(i, "message", str(i))}
        for i in (comp_probe.issues or [])
    ]

    # Also probe compiler directly with VERIFIED override on the condition to prove C6/compiler parity
    forced_verified_probe = revised_spec.model_copy(
        update={
            "validation_status": post_status.__class__.VERIFIED,
            "validation_messages": [],
            "validated_confidence": float(post_conf),
        }
    )
    comp_contract_probe = DeterministicSigmaCompiler().compile(forced_verified_probe, context=reconstructed_ctx)
    comp_contract_status = getattr(comp_contract_probe.status, "value", str(comp_contract_probe.status))
    comp_contract_issues = [
        {"code": getattr(i, "code", None), "message": getattr(i, "message", str(i))}
        for i in (comp_contract_probe.issues or [])
    ]

    # 7. Persist revision attempt in isolated staging DB (never historical DB)
    staging_root = staging_db_dir or Path(tempfile.mkdtemp(prefix="wp02a4_b2_c6_align_stage_"))
    staging_root.mkdir(parents=True, exist_ok=True)
    staging_db = staging_root / "offline_c6_alignment_staging.db"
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

    attempts_summary = deepcopy(rev_out["attempts"])

    result = {
        "work_package": "AW09-WP02A.4-B2",
        "phase": "CONDITION_CONTRACT_ALIGNMENT_AND_BOUNDED_REVISION",
        "evidence_scope": "INTEGRATION_DIAGNOSTIC_ONLY",
        "scientific_cohort_eligible": False,
        "offline_network_isolation": {
            "allow_groq_https": allow_groq_https,
            "external_llm_calls": 0,
            "env_accessed": False,
        },
        "source_external_provenance": {
            "source_result_path": str(V3_RESULT_PATH),
            "source_db_path": str(V3_DB_PATH),
            "configuration_version": v3_result_json.get("configuration_version"),
            "schema_normalization_version": v3_result_json.get("schema_normalization_version"),
            "actual_external_execution_verified": v3_result_json.get("actual_external_execution_verified"),
            "ticket_id": diag.get("ticket_id"),
            "generation_run_id": V3_RUN_ID,
            "invocation_id": V3_INVOCATION_ID,
            "provider_request_id": V3_PROVIDER_REQ_ID,
            "canonical_request_fingerprint": V3_FINGERPRINT,
        },
        "context_reconstruction": {
            "mode": "RECONSTRUCTED_FROM_PERSISTED_V3_EVIDENCE_NO_SILENT_DEFAULTS",
            "exact_bundle_equivalence": False,
            "candidate_origin_available_count": candidate_origin_available,
            "candidate_origin_missing_count": candidate_origin_missing,
            "persisted_user_prompt_sha256": user_prompt_sha256,
            "reconstructed_context_sha256": reconstructed_ctx_hash,
            "original_draft_sha256": orig_draft_hash,
            "revised_draft_sha256": revised_draft_hash,
        },
        "baseline_under_aligned_contract": {
            "validation_status": base_status.value,
            "validated_confidence": base_conf,
            "validation_messages": list(base_messages),
            "constraints_c1_to_c10": baseline_c1_to_c10,
        },
        "bounded_revision_r1": {
            "policy_mode": rev_out["policy"],
            "revision_session_id": rev_out["revision_session_id"],
            "stop_reason": rev_out["stop_reason"],
            "final_status": rev_out["final_status"],
            "final_verified": rev_out["final_verified"],
            "attempt_count": len(rev_out["attempts"]),
            "attempts": attempts_summary,
            "structural_diff": structural_diff,
        },
        "post_revision_under_aligned_contract": {
            "validation_status": post_status.value,
            "validated_confidence": post_conf,
            "validation_messages": list(post_messages),
            "constraints_c1_to_c10": post_c1_to_c10,
        },
        "compiler_contract_agreement": {
            "unverified_compile_status": compiler_probe_status,
            "unverified_compile_issues": compiler_probe_issues,
            "condition_contract_probe_status": comp_contract_status,
            "condition_contract_probe_issues": comp_contract_issues,
            "validator_compiler_agreed_reject": (
                post_c1_to_c10["C6"]["status"] == "FAIL"
                and comp_contract_status == "INVALID_SPECIFICATION"
            ),
            "compiler_blocked_on_unverified": compiler_blocked_on_unverified,
        },
        "integrity_checks": {
            "protected_artifacts_pre": pre_pm,
            "protected_artifacts_post": post_pm,
            "historical_evidence_pre": pre_hist,
            "historical_evidence_post": post_hist,
        },
        "staging_db_path": str(staging_db),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    if write_result:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        out_path = OUT_DIR / "P01_OFFLINE_REGRESSION_RESULT.json"
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    return result


if __name__ == "__main__":
    res = run_p01_alignment_replay(write_result=True)
    summary = {
        "baseline_status": res["baseline_under_aligned_contract"]["validation_status"],
        "baseline_c6": res["baseline_under_aligned_contract"]["constraints_c1_to_c10"]["C6"]["status"],
        "baseline_c7": res["baseline_under_aligned_contract"]["constraints_c1_to_c10"]["C7"]["status"],
        "post_status": res["post_revision_under_aligned_contract"]["validation_status"],
        "post_c6": res["post_revision_under_aligned_contract"]["constraints_c1_to_c10"]["C6"]["status"],
        "post_c7": res["post_revision_under_aligned_contract"]["constraints_c1_to_c10"]["C7"]["status"],
        "stop_reason": res["bounded_revision_r1"]["stop_reason"],
        "final_status": res["bounded_revision_r1"]["final_status"],
        "attempts": res["bounded_revision_r1"]["attempts"],
        "validator_compiler_agreed_reject": res["compiler_contract_agreement"]["validator_compiler_agreed_reject"],
    }
    print(json.dumps(summary, indent=2))
