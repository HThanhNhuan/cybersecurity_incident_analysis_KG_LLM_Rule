"""Authoritative Phase 4 Scientific Evidence, Transformation, and Integrity Service."""

from __future__ import annotations

import hashlib
import json
import logging
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.persistence.models import (
    DetectionSpecificationRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
)

logger = logging.getLogger(__name__)

CANONICAL_CONSTRAINTS = [
    {
        "constraint_id": "C1_ANTI_LEAKAGE",
        "name": "Anti-Leakage & Forbidden Metadata Gate",
        "description": "Forbids benchmark labels, ground-truth targets, or evaluation store keys inside detection specifications.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 574-582",
    },
    {
        "constraint_id": "C2_IDENTITY_BINDING",
        "name": "Ticket & Evidence Bundle Identity Binding",
        "description": "Binds specification strictly to designated ticket_id and evidence_bundle_id from context.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 584-600",
    },
    {
        "constraint_id": "C3_EVIDENCE_ID_REFERENTIAL",
        "name": "Evidence ID Referential Integrity",
        "description": "Every evidence ID cited across techniques, selections, and filters must exist in the context evidence bundle.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 602-622",
    },
    {
        "constraint_id": "C4_EVIDENCE_SET_UNION_INVARIANT",
        "name": "Top-Level vs Component Evidence Set-Union Invariant",
        "description": "Top-level evidence_ids must strictly equal the exact mathematical set union of constituent citations.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 624-648",
    },
    {
        "constraint_id": "C5_TELEMETRY_FIELD_WHITELIST",
        "name": "Authoritative Telemetry Field Whitelist",
        "description": "All queried fields in selection conditions and filters must belong to context required_fields allowlist.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 650-708",
    },
    {
        "constraint_id": "C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION",
        "name": "Condition Expression Syntax & Non-Contradiction Gate",
        "description": "Parses condition AST; detects identifier duplicates, invalid syntax, and mutually exclusive predicates.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 710-764",
    },
    {
        "constraint_id": "C7_ATTACK_STIX_AUTHORITY",
        "name": "MITRE ATT&CK STIX 2.1 Grounding & Authority",
        "description": "Validates technique IDs against STIX 2.1 taxonomy, subtechnique flag, parent ID, and revocation status.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 766-880",
    },
    {
        "constraint_id": "C8_LOGSOURCE_GROUNDING",
        "name": "LogSource Category/Product/Service Grounding",
        "description": "Verifies that category, product, and service are grounded in detection context platforms and log sources.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 882-953",
    },
    {
        "constraint_id": "C9_OPERATOR_VALUE_SEMANTICS",
        "name": "Operator & Value Type/Wildcard Semantics",
        "description": "Verifies operator syntax compatibility (equals requires scalar without wildcards, in requires list, regex compiles).",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 979-985",
    },
    {
        "constraint_id": "C10_EVIDENCE_CONTENT_CLAIM_SUPPORT",
        "name": "Field-Level Evidence Content & Indicator Claim Support",
        "description": "Verifies cited evidence items substantiate claimed process executables, indicators, or network values.",
        "authoritative_source": "backend/detection_spec/detection_spec_validator.py:lines 986-1270",
    },
]

ALLOWED_ARTIFACT_ROOTS = [
    Path("outputs/rule_generation").resolve(),
    Path("outputs/rule_validation").resolve(),
    Path("outputs").resolve(),
    Path("data/run_artifacts").resolve(),
]


def validate_confidence_factor(
    val: Any, min_val: float = 0.0, max_val: float = 1.0
) -> Tuple[bool, Optional[float], Optional[str]]:
    """
    Validates that a factor is a finite numeric value within [min_val, max_val].
    Explicitly rejects booleans, None, strings, NaN, Infinity, and out-of-range numbers.
    Preserves legitimate numeric zero (0.0).
    Returns (is_valid, float_val, error_reason).
    """
    if val is None:
        return False, None, "MISSING"
    if isinstance(val, bool):
        return False, None, f"BOOLEAN_DISALLOWED ({val})"
    if not isinstance(val, (int, float)):
        return False, None, f"NON_NUMERIC_TYPE ({type(val).__name__})"
    if math.isnan(val):
        return False, None, "NAN_DISALLOWED"
    if math.isinf(val):
        return False, None, "INFINITY_DISALLOWED"
    f_val = float(val)
    if not (min_val <= f_val <= max_val):
        return False, None, f"OUT_OF_RANGE ({f_val} not in [{min_val}, {max_val}])"
    return True, f_val, None


def recalculate_confidence_from_telemetry(
    validation_status: Optional[str],
    step_meta: Optional[Dict[str, Any]],
    recorded_confidence: Any = None,
) -> Tuple[Optional[float], Optional[str], Dict[str, Any]]:
    """
    Authoritative recalculation of confidence based strictly on persisted telemetry
    and the deterministic formula in DetectionSpecValidator (lines 1541-1613).
    Returns: (recalculated_confidence, formula_branch, factor_decomposition)
    """
    if not validation_status:
        return None, "NOT_RECORDED", {
            "branch": "NOT_RECORDED",
            "recalculated_confidence": None,
            "recalculation_status": "NOT_RECORDED",
            "reason": "Validation status not recorded.",
            "recorded_confidence": recorded_confidence,
        }

    status_upper = str(validation_status).strip().upper()

    if status_upper == "REJECTED":
        formula_branch = "REJECTED"
        c_trace = step_meta.get("confidence_trace") if isinstance(step_meta, dict) else None

        # Check contradictory telemetry in trace if present
        if isinstance(c_trace, dict):
            trace_branch = c_trace.get("formula_branch")
            if trace_branch and str(trace_branch).strip().upper() != "REJECTED":
                return None, formula_branch, {
                    "branch": "REJECTED",
                    "recalculated_confidence": None,
                    "recalculation_status": "CONTRADICTORY_TELEMETRY",
                    "reason": f"Trace formula_branch '{trace_branch}' contradicts REJECTED status.",
                    "recorded_confidence": recorded_confidence,
                }
            trace_final = c_trace.get("final_score")
            if trace_final is not None:
                v_fin, f_fin, _ = validate_confidence_factor(trace_final, 0.0, 1.0)
                if v_fin and abs(f_fin - 0.0) > 1e-4:
                    return None, formula_branch, {
                        "branch": "REJECTED",
                        "recalculated_confidence": None,
                        "recalculation_status": "CONTRADICTORY_TELEMETRY",
                        "reason": f"Trace final_score '{trace_final}' contradicts REJECTED score 0.0.",
                        "recorded_confidence": recorded_confidence,
                    }

        return 0.0, formula_branch, {
            "branch": "REJECTED",
            "score": 0.0,
            "recalculated_confidence": 0.0,
            "recalculation_status": "REPRODUCIBLE",
            "provenance": "DETERMINISTIC_FORMULA_BRANCH",
            "recorded_confidence": recorded_confidence,
        }

    elif status_upper == "NEEDS_REVISION":
        formula_branch = "NEEDS_REVISION"
        c_trace = step_meta.get("confidence_trace") if isinstance(step_meta, dict) else None

        if not isinstance(c_trace, dict):
            return None, formula_branch, {
                "branch": "NEEDS_REVISION",
                "recalculated_confidence": None,
                "recalculation_status": "NOT_REPRODUCIBLE",
                "missing_factors": [
                    "Authoritative grounding telemetry absent; unverified evidence IDs cannot prove grounding"
                ],
                "provenance": "NOT_RECORDED",
                "recorded_confidence": recorded_confidence,
            }

        # Check contradictory formula branch in trace
        trace_branch = c_trace.get("formula_branch")
        if trace_branch and str(trace_branch).strip().upper() != "NEEDS_REVISION":
            return None, formula_branch, {
                "branch": "NEEDS_REVISION",
                "recalculated_confidence": None,
                "recalculation_status": "CONTRADICTORY_TELEMETRY",
                "reason": f"Trace formula_branch '{trace_branch}' contradicts NEEDS_REVISION status.",
                "recorded_confidence": recorded_confidence,
            }

        # In DetectionSpecValidator: sel_ratio = cited_sels / max(1, total_sels); score = min(0.40, 0.40 * sel_ratio)
        has_ratio = "sel_ratio" in c_trace and c_trace["sel_ratio"] is not None
        has_score = "sel_score" in c_trace and c_trace["sel_score"] is not None

        effective_sel: Optional[float] = None
        if has_ratio and has_score:
            v_r, f_r, err_r = validate_confidence_factor(c_trace["sel_ratio"], 0.0, 1.0)
            v_s, f_s, err_s = validate_confidence_factor(c_trace["sel_score"], 0.0, 1.0)
            if not v_r or not v_s:
                return None, formula_branch, {
                    "branch": "NEEDS_REVISION",
                    "recalculated_confidence": None,
                    "recalculation_status": "MALFORMED",
                    "malformed_factors": [f"sel_ratio: {err_r}"] if not v_r else [f"sel_score: {err_s}"],
                    "recorded_confidence": recorded_confidence,
                }
            if abs(f_r - f_s) > 1e-4:
                return None, formula_branch, {
                    "branch": "NEEDS_REVISION",
                    "recalculated_confidence": None,
                    "recalculation_status": "CONTRADICTORY_TELEMETRY",
                    "reason": f"Conflicting selector values: sel_ratio={f_r} vs sel_score={f_s}.",
                    "recorded_confidence": recorded_confidence,
                }
            effective_sel = f_r
        elif has_ratio:
            v_r, f_r, err_r = validate_confidence_factor(c_trace["sel_ratio"], 0.0, 1.0)
            if not v_r:
                return None, formula_branch, {
                    "branch": "NEEDS_REVISION",
                    "recalculated_confidence": None,
                    "recalculation_status": "MALFORMED",
                    "malformed_factors": [f"sel_ratio: {err_r}"],
                    "recorded_confidence": recorded_confidence,
                }
            effective_sel = f_r
        elif has_score:
            v_s, f_s, err_s = validate_confidence_factor(c_trace["sel_score"], 0.0, 1.0)
            if not v_s:
                return None, formula_branch, {
                    "branch": "NEEDS_REVISION",
                    "recalculated_confidence": None,
                    "recalculation_status": "MALFORMED",
                    "malformed_factors": [f"sel_score: {err_s}"],
                    "recorded_confidence": recorded_confidence,
                }
            effective_sel = f_s
        else:
            return None, formula_branch, {
                "branch": "NEEDS_REVISION",
                "recalculated_confidence": None,
                "recalculation_status": "NOT_REPRODUCIBLE",
                "missing_factors": ["sel_ratio / sel_score (authoritative grounding trace absent)"],
                "provenance": "NOT_RECORDED",
                "recorded_confidence": recorded_confidence,
            }

        recalculated = round(min(0.40, 0.40 * effective_sel), 4)

        # Check contradictory final_score in trace if present
        trace_final = c_trace.get("final_score")
        if trace_final is not None:
            v_fin, f_fin, _ = validate_confidence_factor(trace_final, 0.0, 1.0)
            if v_fin and abs(f_fin - recalculated) > 1e-4:
                return None, formula_branch, {
                    "branch": "NEEDS_REVISION",
                    "recalculated_confidence": None,
                    "recalculation_status": "CONTRADICTORY_TELEMETRY",
                    "reason": f"Trace final_score {f_fin} contradicts recalculated {recalculated}.",
                    "recorded_confidence": recorded_confidence,
                }

        return recalculated, formula_branch, {
            "branch": "NEEDS_REVISION",
            "sel_ratio": effective_sel,
            "cap": 0.40,
            "recalculated_confidence": recalculated,
            "trace_final_score": trace_final,
            "recalculation_status": "REPRODUCIBLE",
            "provenance": "RECALCULATED_FROM_AUTHORITATIVE_TRACE",
            "recorded_confidence": recorded_confidence,
        }

    elif status_upper == "VERIFIED":
        formula_branch = "VERIFIED"
        c_trace = step_meta.get("confidence_trace") if isinstance(step_meta, dict) else None

        if not isinstance(c_trace, dict):
            return None, formula_branch, {
                "branch": "VERIFIED",
                "status": "NOT_RECORDED",
                "recalculated_confidence": None,
                "recalculation_status": "NOT_REPRODUCIBLE",
                "missing_factors": [
                    "selection_score",
                    "technique_score",
                    "log_source_score",
                    "evidence_score",
                ],
                "reason": "Factor decomposition inputs were not recorded in historical database records.",
                "provenance": "NOT_RECORDED",
                "recorded_confidence": recorded_confidence,
            }

        # Check contradictory formula branch in trace
        trace_branch = c_trace.get("formula_branch")
        if trace_branch and str(trace_branch).strip().upper() != "VERIFIED":
            return None, formula_branch, {
                "branch": "VERIFIED",
                "recalculated_confidence": None,
                "recalculation_status": "CONTRADICTORY_TELEMETRY",
                "reason": f"Trace formula_branch '{trace_branch}' contradicts VERIFIED status.",
                "recorded_confidence": recorded_confidence,
            }

        # Selection factor: None-aware conflict check between sel_ratio and sel_score
        has_sel_ratio = "sel_ratio" in c_trace and c_trace["sel_ratio"] is not None
        has_sel_score = "sel_score" in c_trace and c_trace["sel_score"] is not None

        raw_sel: Any = None
        if has_sel_ratio and has_sel_score:
            v_r, f_r, err_r = validate_confidence_factor(c_trace["sel_ratio"], 0.0, 1.0)
            v_s, f_s, err_s = validate_confidence_factor(c_trace["sel_score"], 0.0, 1.0)
            if not v_r or not v_s:
                return None, formula_branch, {
                    "branch": "VERIFIED",
                    "recalculated_confidence": None,
                    "recalculation_status": "MALFORMED",
                    "malformed_factors": [f"sel_ratio: {err_r}"] if not v_r else [f"sel_score: {err_s}"],
                    "recorded_confidence": recorded_confidence,
                }
            if abs(f_r - f_s) > 1e-4:
                return None, formula_branch, {
                    "branch": "VERIFIED",
                    "recalculated_confidence": None,
                    "recalculation_status": "CONTRADICTORY_TELEMETRY",
                    "reason": f"Conflicting selector values in trace: sel_ratio={f_r} vs sel_score={f_s}.",
                    "recorded_confidence": recorded_confidence,
                }
            raw_sel = f_r
        elif has_sel_score:
            raw_sel = c_trace["sel_score"]
        elif has_sel_ratio:
            raw_sel = c_trace["sel_ratio"]

        factor_raws = {
            "selection_score": raw_sel,
            "technique_score": c_trace.get("tech_score"),
            "log_source_score": c_trace.get("log_score"),
            "evidence_score": c_trace.get("ev_score"),
        }

        missing_factors = []
        malformed_factors = []
        validated_factors: Dict[str, float] = {}

        for fname, fval in factor_raws.items():
            is_valid, float_val, err_reason = validate_confidence_factor(fval, 0.0, 1.0)
            if not is_valid:
                if err_reason == "MISSING":
                    missing_factors.append(fname)
                else:
                    malformed_factors.append(f"{fname} ({err_reason})")
            else:
                validated_factors[fname] = float_val

        if malformed_factors:
            return None, formula_branch, {
                "branch": "VERIFIED",
                "recalculated_confidence": None,
                "recalculation_status": "MALFORMED",
                "malformed_factors": malformed_factors,
                "provenance": "MALFORMED_TRACE",
                "recorded_confidence": recorded_confidence,
            }

        if missing_factors:
            return None, formula_branch, {
                "branch": "VERIFIED",
                "recalculated_confidence": None,
                "recalculation_status": "NOT_REPRODUCIBLE",
                "missing_factors": missing_factors,
                "provenance": "PARTIAL_TRACE",
                "recorded_confidence": recorded_confidence,
            }

        # All 4 factors are finite valid floats in [0.0, 1.0]
        sel_s = validated_factors["selection_score"]
        tech_s = validated_factors["technique_score"]
        log_s = validated_factors["log_source_score"]
        ev_s = validated_factors["evidence_score"]

        raw_s = 0.40 * sel_s + 0.30 * tech_s + 0.20 * log_s + 0.10 * ev_s
        recalculated = round(max(0.70, min(1.0, raw_s)), 4)

        # Check contradictory final_score / clamped_score in trace if present
        trace_final = c_trace.get("final_score")
        if trace_final is not None:
            v_fin, f_fin, _ = validate_confidence_factor(trace_final, 0.0, 1.0)
            if v_fin and abs(f_fin - recalculated) > 1e-4:
                return None, formula_branch, {
                    "branch": "VERIFIED",
                    "recalculated_confidence": None,
                    "recalculation_status": "CONTRADICTORY_TELEMETRY",
                    "reason": f"Trace final_score {f_fin} contradicts recalculated {recalculated}.",
                    "recorded_confidence": recorded_confidence,
                }

        trace_clamped = c_trace.get("clamped_score")
        if trace_clamped is not None:
            v_cl, f_cl, _ = validate_confidence_factor(trace_clamped, 0.0, 1.0)
            if v_cl and abs(f_cl - recalculated) > 1e-4:
                return None, formula_branch, {
                    "branch": "VERIFIED",
                    "recalculated_confidence": None,
                    "recalculation_status": "CONTRADICTORY_TELEMETRY",
                    "reason": f"Trace clamped_score {f_cl} contradicts recalculated {recalculated}.",
                    "recorded_confidence": recorded_confidence,
                }

        return recalculated, formula_branch, {
            "branch": "VERIFIED",
            "selection_score": sel_s,
            "technique_score": tech_s,
            "log_source_score": log_s,
            "evidence_score": ev_s,
            "raw_score": round(raw_s, 4),
            "recalculated_confidence": recalculated,
            "trace_final_score": trace_final,
            "formula": "0.40*sel + 0.30*tech + 0.20*log + 0.10*ev",
            "recalculation_status": "REPRODUCIBLE",
            "provenance": "INDEPENDENTLY_RECALCULATED_FROM_FACTORS",
            "recorded_confidence": recorded_confidence,
        }

    else:
        return None, "NOT_RECORDED", {
            "branch": "NOT_RECORDED",
            "recalculated_confidence": None,
            "recalculation_status": "NOT_RECORDED",
            "reason": f"Unrecognized validation status '{validation_status}'.",
            "recorded_confidence": recorded_confidence,
        }


class Phase4EvidenceService:
    """Service providing read-only scientific evidence and lineage verification for Phase 4."""

    def __init__(self, repo_root: Optional[Path] = None):
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent.parent

    def get_stage9_diagnostics(self, run_id: str, session: Session) -> Dict[str, Any]:
        """Expose run-scoped Stage 9 (SPEC_VERIFIED) verification diagnostics."""
        run = session.query(GenerationRunRecord).filter_by(id=run_id).first()
        if not run:
            raise ValueError(f"Generation run '{run_id}' not found.")

        step = (
            session.query(GenerationStepRecord)
            .filter_by(generation_run_id=run.id, stage_name="SPEC_VERIFIED")
            .first()
        )

        step_meta = (step.step_metadata if step and step.step_metadata else {}) if step else {}
        stage_status = step.status if step else "NOT_REACHED"
        execution_mode = step.execution_mode if step else None
        duration_ms = step.duration_ms if step else None

        spec_rec = session.query(DetectionSpecificationRecord).filter_by(generation_run_id=run.id).first()

        validation_status = (
            spec_rec.validation_status
            if spec_rec
            else step_meta.get("validation_status")
        )
        if validation_status is None and stage_status == "FAILED":
            validation_status = "REJECTED"
        elif validation_status is None and stage_status == "SUCCESS":
            validation_status = "VERIFIED"
        recorded_confidence = (
            spec_rec.validated_confidence
            if spec_rec
            else step_meta.get("validated_confidence")
        )

        val_messages = step_meta.get("validation_messages", [])
        if not isinstance(val_messages, list):
            val_messages = [str(val_messages)]
        if not val_messages:
            derived_msgs: List[str] = []
            if step_meta.get("error"):
                derived_msgs.append(str(step_meta["error"]))
            c0_obj = step_meta.get("c0") or {}
            for v in (c0_obj.get("c0_violations") or []):
                if str(v) not in derived_msgs:
                    derived_msgs.append(str(v))
            beh_obj = step_meta.get("behavioral_verification") or {}
            for v in (beh_obj.get("violations") or []):
                if str(v) not in derived_msgs:
                    derived_msgs.append(str(v))
            val_messages = derived_msgs

        # Recalculate confidence only for legacy non-E2 runs; E2 preserves null confidence semantics
        if getattr(run, "generation_architecture", None) == "task03j_e2_brgdg_v1":
            recorded_confidence = None
            recalculated_confidence = None
            formula_branch = "NOT_APPLICABLE_E2_VERIFIER"
            factor_decomposition = None
        else:
            recalculated_confidence, formula_branch, factor_decomposition = recalculate_confidence_from_telemetry(
                validation_status, step_meta, recorded_confidence
            )

        # Derived constraint diagnostics from persisted messages
        derived_diagnostics: List[Dict[str, Any]] = []
        for msg in val_messages:
            msg_lower = msg.lower()
            if "claim support" in msg_lower or "claim mismatch" in msg_lower or "lacking process" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C10_EVIDENCE_CONTENT_CLAIM_SUPPORT",
                    "name": "Field-Level Evidence Content & Indicator Claim Support",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "subtechnique" in msg_lower or "parent technique" in msg_lower or "technique mismatch" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C7_ATTACK_STIX_AUTHORITY",
                    "name": "MITRE ATT&CK STIX 2.1 Grounding & Authority",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "forbidden evaluation metadata" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C1_ANTI_LEAKAGE",
                    "name": "Anti-Leakage & Forbidden Metadata Gate",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "identity mismatch" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C2_IDENTITY_BINDING",
                    "name": "Ticket & Evidence Bundle Identity Binding",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "unknown evidence id" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C3_EVIDENCE_ID_REFERENTIAL",
                    "name": "Evidence ID Referential Integrity",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "top-level evidence_ids inconsistency" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C4_EVIDENCE_SET_UNION_INVARIANT",
                    "name": "Top-Level vs Component Evidence Set-Union Invariant",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "telemetry field" in msg_lower or "required_fields" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C5_TELEMETRY_FIELD_WHITELIST",
                    "name": "Authoritative Telemetry Field Whitelist",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "contradictory" in msg_lower or "condition expression" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION",
                    "name": "Condition Expression Syntax & Non-Contradiction Gate",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "log source" in msg_lower or "logsource" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C8_LOGSOURCE_GROUNDING",
                    "name": "LogSource Category/Product/Service Grounding",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })
            elif "operator" in msg_lower:
                derived_diagnostics.append({
                    "constraint_id": "C9_OPERATOR_VALUE_SEMANTICS",
                    "name": "Operator & Value Type/Wildcard Semantics",
                    "decision": "FAIL",
                    "evidence_tag": "DERIVED",
                    "extracted_message": msg,
                })

        if stage_status in ("SKIPPED", "NOT_REACHED") or validation_status is None:
            gate_decision = "SKIPPED"
        else:
            gate_decision = "PERMITTED" if validation_status == "VERIFIED" else "BLOCKED"

        criterion_traces = step_meta.get("criterion_traces")
        confidence_trace = step_meta.get("confidence_trace")
        crit_availability = "PROSPECTIVELY_RECORDED" if criterion_traces else "NOT_RECORDED"
        ev_class = "PROSPECTIVELY_INSTRUMENTED" if criterion_traces else "HISTORICALLY_RECORDED"

        return {
            "generation_run_id": run.id,
            "ticket_id": run.ticket_id,
            "stage_status": stage_status,
            "execution_mode": execution_mode,
            "duration_ms": duration_ms,
            "validation_status": validation_status,
            "recorded_validated_confidence": recorded_confidence,
            "recalculated_validated_confidence": recalculated_confidence,
            "confidence_formula_branch": formula_branch,
            "confidence_factor_decomposition": factor_decomposition,
            "validation_messages": val_messages,
            "canonical_constraint_catalog": CANONICAL_CONSTRAINTS,
            "criterion_telemetry_availability": crit_availability,
            "criterion_traces": criterion_traces,
            "confidence_trace": confidence_trace,
            "derived_constraint_diagnostics": derived_diagnostics,
            "field_decisions": None,
            "compilation_gate_decision": gate_decision,
            "evidence_classification": ev_class,
            "scientific_notice": (
                "Individual C1-C10 constraint outcomes are NOT_RECORDED in historical database records. "
                "Constraint diagnostics are DERIVED from recorded failure messages. Unmentioned constraints "
                "cannot be inferred as passed."
            ),
        }

    def _resolve_rule_and_run(
        self, identifier: str, session: Session
    ) -> Tuple[Optional[SigmaRuleRecord], Optional[GenerationRunRecord], Optional[DetectionSpecificationRecord]]:
        """Resolve rule, run, and specification records by either rule_id or run_id."""
        rule = session.query(SigmaRuleRecord).filter_by(id=identifier).first()
        run = None
        spec = None

        if rule:
            if rule.generation_run_id:
                run = session.query(GenerationRunRecord).filter_by(id=rule.generation_run_id).first()
            if rule.detection_specification_id:
                spec = session.query(DetectionSpecificationRecord).filter_by(id=rule.detection_specification_id).first()
        else:
            run = session.query(GenerationRunRecord).filter_by(id=identifier).first()
            if run:
                rule = session.query(SigmaRuleRecord).filter_by(generation_run_id=run.id).first()
                spec = session.query(DetectionSpecificationRecord).filter_by(generation_run_id=run.id).first()

        return rule, run, spec

    def get_transformation_trace(self, identifier: str, session: Session) -> Dict[str, Any]:
        """Expose specification-to-Sigma transformation trace and predicate alignment."""
        rule, run, spec = self._resolve_rule_and_run(identifier, session)

        if not rule and not run and not spec:
            raise ValueError(f"Resource with identifier '{identifier}' not found.")

        # Determine specification status
        if spec:
            spec_status = "PERSISTED"
            spec_title = spec.title
            spec_sels = spec.selection_conditions or []
            spec_flts = spec.filters or []
            spec_cond = spec.condition
            spec_log = spec.log_source or {}
            spec_techs = spec.attack_techniques or []
        elif run and run.status == "FAILED" and run.current_stage == "SPEC_VERIFIED":
            spec_status = "REJECTED_UNPERSISTED"
            spec_title = None
            spec_sels = []
            spec_flts = []
            spec_cond = None
            spec_log = None
            spec_techs = []
        elif run and run.mode == "FROZEN_DEMO":
            spec_status = "FROZEN_RECORDED"
            spec_title = None
            spec_sels = []
            spec_flts = []
            spec_cond = None
            spec_log = None
            spec_techs = []
        else:
            spec_status = "NOT_AVAILABLE"
            spec_title = None
            spec_sels = []
            spec_flts = []
            spec_cond = None
            spec_log = None
            spec_techs = []

        yaml_text = rule.sigma_yaml if rule else None
        yaml_rule_id = None
        yaml_condition = None

        if yaml_text:
            m_id = re.search(r"^id:\s*([a-f0-9\-]+)", yaml_text, re.MULTILINE)
            if m_id:
                yaml_rule_id = m_id.group(1).strip()
            m_cond = re.search(r"condition:\s*(.+)$", yaml_text, re.MULTILINE)
            if m_cond:
                yaml_condition = m_cond.group(1).strip()

        # Fetch translation query if rule exists
        trans_rec = (
            session.query(TranslationRunRecord).filter_by(rule_id=rule.id).first()
            if rule
            else None
        )
        translated_spl = trans_rec.query_text if trans_rec else None

        # Build predicate alignments
        alignments: List[Dict[str, Any]] = []

        # Supported operator mapping reference
        op_map = {
            "equals": None,
            "contains": "|contains",
            "startswith": "|startswith",
            "endswith": "|endswith",
            "regex": "|re",
            "in": None,
        }

        all_predicates = [(s, "selection") for s in spec_sels] + [(f, "filter") for f in spec_flts]

        for p_dict, p_type in all_predicates:
            cid = p_dict.get("selection_id") or p_dict.get("filter_id") or "pred"
            fld = p_dict.get("field", "")
            op = p_dict.get("operator", "")
            val = p_dict.get("value")
            eids = p_dict.get("evidence_ids", [])

            modifier = op_map.get(op, "UNSUPPORTED")
            modifier_str = modifier if modifier else None
            field_key = f"{fld}{modifier}" if modifier else fld

            compiled_dict = {field_key: val}

            # Align with SPL tokens using structured matching without manufactured partials
            spl_token = None
            alignment_status = "UNRESOLVED"

            if translated_spl and fld:
                escaped_fld = re.escape(fld)
                val_str = str(val) if not isinstance(val, list) else ""
                escaped_val = re.escape(val_str)

                if op == "endswith":
                    pattern = rf'{escaped_fld}\s*=\s*"\*{escaped_val}"'
                    m = re.search(pattern, translated_spl)
                    if m:
                        spl_token = m.group(0)
                        alignment_status = "OPERATOR_WILDCARD_MATCH"
                elif op == "contains":
                    pattern = rf'{escaped_fld}\s*=\s*"\*{escaped_val}\*"'
                    m = re.search(pattern, translated_spl)
                    if m:
                        spl_token = m.group(0)
                        alignment_status = "OPERATOR_WILDCARD_MATCH"
                elif op == "startswith":
                    pattern = rf'{escaped_fld}\s*=\s*"{escaped_val}\*"'
                    m = re.search(pattern, translated_spl)
                    if m:
                        spl_token = m.group(0)
                        alignment_status = "OPERATOR_WILDCARD_MATCH"
                elif op == "equals":
                    pattern = rf'{escaped_fld}\s*=\s*"{escaped_val}"'
                    m = re.search(pattern, translated_spl)
                    if m:
                        spl_token = m.group(0)
                        alignment_status = "EXACT_TOKEN_MATCH"
                elif op == "in" and isinstance(val, list):
                    # Check for IN list or disjunction
                    tokens = [f'{fld}="*{v}*"' if "*" in str(v) else f'{fld}="{v}"' for v in val]
                    disjunction = " OR ".join(tokens)
                    if disjunction in translated_spl:
                        spl_token = disjunction
                        alignment_status = "LIST_DISJUNCTION_MATCH"
                    else:
                        in_pattern = rf'{escaped_fld}\s+IN\s*\([^)]+\)'
                        m = re.search(in_pattern, translated_spl)
                        if m:
                            spl_token = m.group(0)
                            alignment_status = "LIST_IN_MATCH"
                # If no structured pattern matched, alignment remains UNRESOLVED with spl_token=None

            alignments.append({
                "component_id": cid,
                "component_type": p_type,
                "field": fld,
                "spec_operator": op,
                "sigma_modifier": modifier_str,
                "spec_value": val,
                "compiled_sigma_predicate": compiled_dict,
                "aligned_spl_token": spl_token,
                "spl_alignment_status": alignment_status,
                "evidence_ids": eids,
            })

        # Attack tags mapping
        tag_mappings: List[Dict[str, str]] = []
        for t in spec_techs:
            tid = t.get("attack_id", "").lower().strip()
            if tid:
                tag_mappings.append({
                    "attack_id": t.get("attack_id"),
                    "technique_name": t.get("technique_name", ""),
                    "primary_tag": f"attack.{tid}",
                    "parent_tag": f"attack.{t.get('parent_technique_id', '').lower()}" if t.get("parent_technique_id") else None,
                })

        # Condition comparison
        cond_comparison = {
            "specification_condition": spec_cond,
            "yaml_condition": yaml_condition,
            "preservation_status": (
                "IDENTICAL"
                if spec_cond and yaml_condition and spec_cond.strip() == yaml_condition.strip()
                else ("UNAVAILABLE" if not spec_cond or not yaml_condition else "DIFFERING_SYNTAX")
            ),
        }

        # Compiler metadata
        manifest = rule.manifest if rule and isinstance(rule.manifest, dict) else {}

        return {
            "generation_run_id": run.id if run else (rule.generation_run_id if rule else None),
            "detection_specification_id": spec.id if spec else (rule.detection_specification_id if rule else None),
            "rule_record_id": rule.id if rule else None,
            "yaml_rule_id": yaml_rule_id,
            "logical_rule_id": rule.logical_rule_id if rule else None,
            "rule_version": rule.version if rule else None,
            "specification_status": spec_status,
            "specification_title": spec_title,
            "sigma_yaml": yaml_text,
            "translated_spl": translated_spl,
            "predicate_alignments": alignments,
            "boolean_condition_comparison": cond_comparison,
            "logsource_mapping": spec_log,
            "attack_tag_mapping": tag_mappings,
            "compiler_metadata": manifest if manifest else None,
            "compiler_version": manifest.get("compiler_version") if manifest else None,
            "condition_mapping": manifest.get("condition_mapping") if manifest else None,
            "alignment_provenance": "DERIVED_STRUCTURAL_ALIGNMENT",
            "semantic_equivalence_disclaimer": (
                "Structural predicate alignment represents derived AST mapping. It does not guarantee "
                "universal runtime semantic equivalence across diverse SIEM log normalization pipelines."
            ),
        }

    def get_conformance_evidence(self, identifier: str, session: Session) -> Dict[str, Any]:
        """Expose 5-dimensional conformance and backend translation evidence."""
        rule, run, _ = self._resolve_rule_and_run(identifier, session)

        if not rule and not run:
            raise ValueError(f"Resource with identifier '{identifier}' not found.")

        if not rule:
            return {
                "rule_id": "NONE",
                "generation_run_id": run.id if run else None,
                "logical_rule_id": None,
                "conformance_status": "NOT_RECORDED",
                "recorded_step_duration_ms": None,
                "timing_attribution_note": "Rule was not compiled or validated for this run.",
                "dimensions": [],
                "validation_issues": [],
                "target_backend": "splunk",
                "pipeline": "sysmon",
                "translated_query": None,
                "translation_execution_notice": "Validation and translation were skipped.",
            }

        val_rec = session.query(ValidationRunRecord).filter_by(rule_id=rule.id).first()
        trans_rec = session.query(TranslationRunRecord).filter_by(rule_id=rule.id).first()

        step11 = None
        if run:
            step11 = (
                session.query(GenerationStepRecord)
                .filter_by(generation_run_id=run.id, stage_name="RULE_VALIDATED")
                .first()
            )

        recorded_dur = step11.duration_ms if step11 else None

        timing_note = (
            f"Step wall-clock duration was {recorded_dur} ms. Durations >= 900 ms typically reflect pySigma "
            "module import and plugin discovery overhead on cold start; warm executions take 5-15 ms."
            if recorded_dur is not None
            else "Duration was not recorded (e.g. imported frozen benchmark)."
        )

        step_val = (
            session.query(GenerationStepRecord)
            .filter_by(generation_run_id=(run.id if run else rule.generation_run_id), stage_name="RULE_VALIDATED")
            .first()
        )
        val_meta = (step_val.step_metadata if step_val and step_val.step_metadata else {}) if step_val else {}
        is_prospective = bool(val_meta.get("timing_breakdown_ms") or val_meta.get("toolchain_versions"))

        pysigma_ok = bool(val_rec.pysigma_valid) if val_rec else False
        schema_ok = bool(val_rec.schema_valid) if val_rec else False
        trans_ok = bool(trans_rec and trans_rec.conversion_status == "SUCCESS")

        dimensions = [
            {
                "dimension_number": 1,
                "dimension_name": "Strict YAML Syntax Parsing",
                "tool_invoked": "yaml.safe_load",
                "evaluation_scope": "INDEPENDENT_PARSER",
                "status": "PASS" if (pysigma_ok and schema_ok) else "FAIL",
                "provenance_type": "PROSPECTIVELY_RECORDED" if is_prospective else "DERIVED",
                "provenance_reference": "PyYAML",
                "details": {"encoding": "utf-8"},
            },
            {
                "dimension_number": 2,
                "dimension_name": "Official SigmaHQ JSON Schema Validation",
                "tool_invoked": "jsonschema.Draft202012Validator",
                "evaluation_scope": "INDEPENDENT_PARSER",
                "status": "PASS" if schema_ok else "FAIL",
                "provenance_type": "PROSPECTIVELY_RECORDED" if is_prospective else "HISTORICALLY_RECORDED",
                "provenance_reference": "backend/rule_validation/schemas/sigma-detection-rule-schema.json",
                "details": {"schema_version": "2.0.0"},
            },
            {
                "dimension_number": 3,
                "dimension_name": "pySigma Abstract Syntax Tree Construction",
                "tool_invoked": "sigma.collection.SigmaCollection.from_yaml",
                "evaluation_scope": "INDEPENDENT_PARSER",
                "status": "PASS" if pysigma_ok else "FAIL",
                "provenance_type": "PROSPECTIVELY_RECORDED" if is_prospective else "HISTORICALLY_RECORDED",
                "provenance_reference": "pySigma official PyPI library",
                "details": {},
            },
            {
                "dimension_number": 4,
                "dimension_name": "Condition AST Grammar & Identifier Resolution",
                "tool_invoked": "pySigma internal condition parser",
                "evaluation_scope": "INTERNAL_AST_CHECK",
                "status": "PASS" if pysigma_ok else "FAIL",
                "provenance_type": "DERIVED",
                "provenance_reference": "pySigma condition tree traversal",
                "details": {
                    "note": "Evaluated intrinsically during pySigma AST collection construction, not as a standalone CLI tool."
                },
            },
            {
                "dimension_number": 5,
                "dimension_name": "Target SIEM Backend Translation (Splunk SPL)",
                "tool_invoked": "sigma.backends.splunk.SplunkBackend",
                "evaluation_scope": "TARGET_ADAPTER",
                "status": "PASS" if trans_ok else ("FAIL" if trans_rec else "NOT_EXECUTED"),
                "provenance_type": "HISTORICALLY_RECORDED" if trans_rec else "NOT_EXECUTED",
                "provenance_reference": "pysigma-backend-splunk with sysmon pipeline",
                "details": {
                    "conversion_status": trans_rec.conversion_status if trans_rec else "NOT_RECORDED",
                },
            },
        ]

        issues = val_rec.issues if val_rec and isinstance(val_rec.issues, list) else []
        toolchain_versions = val_meta.get("toolchain_versions")
        timing_breakdown = val_meta.get("timing_breakdown_ms")

        return {
            "rule_id": rule.id,
            "generation_run_id": run.id if run else rule.generation_run_id,
            "logical_rule_id": rule.logical_rule_id,
            "conformance_status": val_rec.conformance_status if val_rec else "NOT_RECORDED",
            "recorded_step_duration_ms": recorded_dur,
            "timing_attribution_note": timing_note,
            "dimensions": dimensions,
            "validation_issues": issues,
            "target_backend": trans_rec.target_backend if trans_rec else "splunk",
            "pipeline": trans_rec.pipeline if trans_rec else "sysmon",
            "toolchain_versions": toolchain_versions,
            "timing_breakdown_ms": timing_breakdown,
            "translated_query": trans_rec.query_text if trans_rec else None,
            "translation_execution_notice": (
                "Offline pySigma AST compilation verified. No live Splunk network query was executed."
            ),
        }

    def get_artifact_integrity(self, identifier: str, session: Session) -> Dict[str, Any]:
        """Perform cryptographic hash and artifact integrity verification."""
        rule, run, _ = self._resolve_rule_and_run(identifier, session)

        if not rule and not run:
            raise ValueError(f"Resource with identifier '{identifier}' not found.")

        if not rule:
            return {
                "rule_id": "NONE",
                "logical_rule_id": None,
                "version": None,
                "generation_run_id": run.id if run else None,
                "stored_sha256": None,
                "inline_yaml_integrity": {"present": False},
                "physical_artifact_integrity": {"is_allowed_root": False, "physical_file_exists": False},
                "overall_integrity_status": "NOT_APPLICABLE",
                "immutability_notice": "No rule was produced for this run.",
            }

        stored_hash = rule.artifact_sha256

        # 1. Inline YAML check
        inline_present = bool(rule.sigma_yaml)
        inline_hash = None
        inline_match = None
        inline_byte_count = None

        if inline_present:
            raw_bytes = rule.sigma_yaml.encode("utf-8")
            inline_hash = hashlib.sha256(raw_bytes).hexdigest()
            inline_byte_count = len(raw_bytes)
            inline_match = bool(stored_hash and inline_hash == stored_hash)

        # 2. Physical artifact check
        raw_path = rule.artifact_path
        path_configured = raw_path
        is_allowed = False
        file_exists = False
        physical_hash = None
        physical_match = None
        physical_byte_count = None
        physical_error = None

        storage_kind = "STANDARD_FILESYSTEM"
        if raw_path:
            # Check for path traversal or absolute escape
            clean_path = raw_path.strip().replace("\\", "/")
            if ".." in clean_path or clean_path.startswith("/") or re.match(r"^[A-Za-z]:", clean_path):
                physical_error = "Disallowed path: path traversal or absolute path outside approved roots."
                is_allowed = False
            else:
                target_file = (self.repo_root / clean_path).resolve()
                is_allowed = False
                for approved_root in ALLOWED_ARTIFACT_ROOTS:
                    try:
                        target_file.relative_to(approved_root.resolve())
                        is_allowed = True
                        break
                    except ValueError:
                        continue
                if (
                    not is_allowed
                    and run is not None
                    and getattr(run, "mode", None) == "FROZEN_E2_RESEARCH_REPLAY"
                    and clean_path.startswith("docs/research_refinement/task03j_e2_closure_runs/")
                    and clean_path.endswith("__M3.json")
                ):
                    frozen_ckpt_root = (self.repo_root / "docs" / "research_refinement" / "task03j_e2_closure_runs").resolve()
                    try:
                        target_file.relative_to(frozen_ckpt_root)
                        is_allowed = True
                        storage_kind = "FROZEN_RESEARCH_CHECKPOINT_JSON"
                    except ValueError:
                        is_allowed = False
                if not is_allowed:
                    physical_error = f"Path '{clean_path}' resolves outside allowed artifact roots."
                else:
                    file_exists = target_file.is_file()
                    if file_exists:
                        try:
                            fbytes = target_file.read_bytes()
                            physical_hash = hashlib.sha256(fbytes).hexdigest()
                            physical_byte_count = len(fbytes)
                            physical_match = bool(stored_hash and physical_hash == stored_hash) if storage_kind == "STANDARD_FILESYSTEM" else None
                        except Exception as exc:
                            physical_error = f"Error reading artifact file: {exc}"
                    else:
                        physical_error = f"Configured artifact file does not exist: {target_file}"

        # Determine overall integrity status
        if not stored_hash:
            overall = "MISSING_STORED_HASH"
        elif inline_present and inline_match is True:
            overall = "VERIFIED_MATCH"
        elif path_configured and physical_match is True:
            overall = "VERIFIED_MATCH"
        elif path_configured and not file_exists and not inline_present:
            overall = "MISSING_ARTIFACT"
        elif (inline_present and inline_match is False) or (path_configured and file_exists and physical_match is False):
            overall = "MISMATCH"
        else:
            overall = "NOT_APPLICABLE"

        step_ready = (
            session.query(GenerationStepRecord)
            .filter_by(generation_run_id=(run.id if run else rule.generation_run_id), stage_name="RULE_READY")
            .first()
        )
        ready_meta = (step_ready.step_metadata if step_ready and step_ready.step_metadata else {}) if step_ready else {}
        storage_backend = ready_meta.get("storage_backend", "DATABASE_INLINE_AND_FILESYSTEM" if (rule and rule.sigma_yaml) else None)
        lifecycle_state = ready_meta.get("lifecycle_state", "RULE_READY" if rule else None)

        return {
            "rule_id": rule.id,
            "logical_rule_id": rule.logical_rule_id,
            "version": rule.version,
            "generation_run_id": run.id if run else rule.generation_run_id,
            "stored_sha256": stored_hash,
            "storage_backend": storage_backend,
            "lifecycle_state": lifecycle_state,
            "inline_yaml_integrity": {
                "present": inline_present,
                "recomputed_sha256": inline_hash,
                "stored_sha256": stored_hash,
                "hash_match": inline_match,
                "byte_count": inline_byte_count,
                "encoding": "utf-8",
            },
            "physical_artifact_integrity": {
                "path_configured": path_configured,
                "storage_kind": storage_kind,
                "is_allowed_root": is_allowed,
                "physical_file_exists": file_exists,
                "recomputed_sha256": physical_hash,
                "stored_sha256": stored_hash,
                "hash_match": physical_match,
                "byte_count": physical_byte_count,
                "error": physical_error,
            },
            "overall_integrity_status": overall,
            "immutability_notice": (
                "Integrity is verified application-level via SHA-256 comparison against stored hash; "
                "no hardware-level WORM or write-lock is asserted."
            ),
        }
