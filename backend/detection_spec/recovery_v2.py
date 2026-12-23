"""AW09 WP03 Recovery V2 / V2.1 — Separately Versioned Grounded Telemetry, Revision & Verification Path.

Does NOT modify frozen V1 defaults or weaken C0 / DetectionSpecValidator / SigmaCompiler gates.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.context_models import ContextGraphPathItem, DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.draft_revision import (
    RevisionOrchestrator,
    draft_sha256,
    validate_spec,
)
from backend.detection_spec.integration_preflight_c0 import IntegrationPreflightServiceC0
from backend.detection_spec.typed_predicate_grounding import (
    ATTACK_ID_RE,
    LOGSOURCE_TOKEN_RE,
    SIGMA_SCHEMA_FIELDS,
    TELEMETRY_SERVICE_RE,
)
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.mitre_attack_service import MITREAttackService

RECOVERY_V2_VERSION = "recovery_v2.1"

TELEMETRY_SERVICE_CATEGORY_MAP: Dict[str, List[str]] = {
    "sysmon": [
        "process_creation",
        "file_event",
        "registry_event",
        "dns_query",
        "network_connection",
        "process_access",
    ],
    "powershell": ["powershell", "ps_script"],
    "ps_script": ["ps_script", "powershell"],
    "scriptblock logging": ["ps_script", "powershell"],
    "windows security": ["security", "process_creation"],
    "auditd": ["process_creation", "file_event", "network_connection"],
}

CANONICAL_LOGSOURCE_ALIASES: Dict[str, str] = {
    "process": "process_creation",
    "processes": "process_creation",
    "process_execution": "process_creation",
    "network": "network_connection",
    "network_traffic": "network_connection",
    "dns": "dns_query",
    "registry": "registry_event",
    "file": "file_event",
}

# A3: Only unambiguous case/underscore equivalents; ambiguous aliases (process_name, process.parent.name, dest_domain) removed.
CANONICAL_FIELD_ALIASES: Dict[str, str] = {
    "command_line": "CommandLine",
    "process_command_line": "CommandLine",
    "cmdline": "CommandLine",
    "image": "Image",
    "original_file_name": "OriginalFileName",
    "parent_image": "ParentImage",
    "parent_command_line": "ParentCommandLine",
    "target_filename": "TargetFilename",
    "target_object": "TargetObject",
    "query_name": "QueryName",
    "destination_ip": "DestinationIp",
    "destination_port": "DestinationPort",
    "destination_hostname": "DestinationHostname",
    "source_ip": "SourceIp",
    "source_port": "SourcePort",
    "source_image": "SourceImage",
    "target_image": "TargetImage",
    "granted_access": "GrantedAccess",
    "script_block_text": "ScriptBlockText",
    "event_id": "EventID",
    "details": "Details",
    "user": "User",
    "protocol": "Protocol",
}

_DISALLOWED_REPAIR_TYPES: Set[str] = {
    "DROP_UNKNOWN_FIELD_COMPONENT",
    "REASSIGN_CITATION_LEXICAL",
}


def compute_token_budget_v21(
    *,
    system_prompt: str,
    user_prompt: str,
    response_schema: Dict[str, Any],
    num_ctx: int = 16384,
    num_predict: int = 8192,
    provider_overhead_tokens: int = 128,
) -> Dict[str, Any]:
    """D: Compute token-based context-budget eligibility using tiktoken (cl100k_base) or conservative char/3 bound."""
    schema_str = json.dumps(response_schema, sort_keys=True)
    method = "tiktoken:cl100k_base"
    try:
        import tiktoken  # type: ignore
        enc = tiktoken.get_encoding("cl100k_base")
        sys_toks = len(enc.encode(system_prompt))
        usr_toks = len(enc.encode(user_prompt))
        sch_toks = len(enc.encode(schema_str))
    except Exception:
        method = "conservative_chars_div_3"
        sys_toks = (len(system_prompt) + 2) // 3
        usr_toks = (len(user_prompt) + 2) // 3
        sch_toks = (len(schema_str) + 2) // 3

    total_input_tokens = sys_toks + usr_toks + sch_toks + provider_overhead_tokens
    remaining_for_generation = num_ctx - total_input_tokens
    fits_with_num_predict = remaining_for_generation >= num_predict
    return {
        "tokenizer": method,
        "system_prompt_tokens": sys_toks,
        "user_prompt_tokens": usr_toks,
        "response_schema_tokens": sch_toks,
        "provider_overhead_tokens": provider_overhead_tokens,
        "total_input_tokens": total_input_tokens,
        "num_ctx": num_ctx,
        "num_predict": num_predict,
        "remaining_for_generation": remaining_for_generation,
        "budget_safe": fits_with_num_predict and total_input_tokens < num_ctx,
    }


def reconstruct_generation_context(context_json: Dict[str, Any]) -> DetectionGenerationContext:
    """Reconstruct DetectionGenerationContext from serialized JSON while preserving PrivateAttr graph_context."""
    payload = copy.deepcopy(context_json)
    raw_graph = payload.pop("graph_context", None)
    ctx = DetectionGenerationContext.model_validate(payload)
    if raw_graph:
        ctx.graph_context = [
            g if isinstance(g, ContextGraphPathItem) else ContextGraphPathItem.model_validate(g)
            for g in raw_graph
        ]
    return ctx


def build_telemetry_provenance_record(
    *,
    promoted_services: List[str],
    promoted_categories: List[str],
    evidence_lineage: List[str],
) -> Dict[str, Any]:
    """Build explicit provenance metadata for Recovery V2.1 telemetry schema injection."""
    return {
        "schema_version": RECOVERY_V2_VERSION,
        "source": "backend.detection_spec.typed_predicate_grounding.SIGMA_SCHEMA_FIELDS+LOGSOURCE_PLATFORM_MAP",
        "scope": "SCHEMA_COMPATIBILITY_ONLY_NOT_INCIDENT_PREDICATE_SUPPORT",
        "schema_compatibility_only": True,
        "promoted_services": list(promoted_services),
        "promoted_categories": list(promoted_categories),
        "evidence_lineage": list(evidence_lineage),
    }


def enrich_context_for_recovery_v2(
    context: DetectionGenerationContext,
    *,
    grounding_result: Optional[Dict[str, Any]] = None,
    base_evidence_items: Optional[List[Any]] = None,
    mitre_service: Optional[MITREAttackService] = None,
) -> DetectionGenerationContext:
    """Return a Recovery V2.1 enriched copy of context with strict M2/M3 base-telemetry isolation (A1, A2, A5)."""
    ctx = context.model_copy(deep=True)
    ctx.graph_context = list(context.graph_context)
    det = copy.deepcopy(ctx.detection_context or {})

    # A2: Shared base evidence pool (excluding GRAPH_DISCOVERED items)
    if base_evidence_items is not None:
        telemetry_pool = [
            e for e in base_evidence_items
            if str(getattr(e, "candidate_origin", "") or "").upper() != "GRAPH_DISCOVERED"
        ]
    else:
        telemetry_pool = [
            e for e in ctx.evidence_items
            if str(getattr(e, "candidate_origin", "") or "").upper() != "GRAPH_DISCOVERED"
        ]
    base_ev_ids: Set[str] = {
        str(getattr(e, "evidence_id", "") or (e.get("evidence_id") if isinstance(e, dict) else ""))
        for e in telemetry_pool
    }

    promoted_services: List[str] = []
    promoted_categories: List[str] = []
    telemetry_lineage: List[str] = []
    m3_kg_telemetry_records: List[Dict[str, Any]] = []

    if grounding_result:
        for sr in grounding_result.get("typed_support_records") or []:
            ct = sr.get("component_type")
            val = str(sr.get("canonical_value") or "").strip().lower()
            sr_ev_ids = [str(x) for x in (sr.get("supporting_evidence_ids") or []) if x]
            if not sr_ev_ids and sr.get("evidence_id"):
                sr_ev_ids = [str(sr["evidence_id"])]
            ev_id = sr_ev_ids[0] if sr_ev_ids else ""
            if ct in ("TELEMETRY_SOURCE", "LOGSOURCE") and sr_ev_ids and any(eid not in base_ev_ids for eid in sr_ev_ids):
                # A2: Attribute KG-only telemetry records separately to M3 without altering shared base telemetry
                m3_kg_telemetry_records.append(dict(sr))
                continue
            if ct == "TELEMETRY_SOURCE" and val:
                if val not in promoted_services:
                    promoted_services.append(val)
                if ev_id and ev_id not in telemetry_lineage:
                    telemetry_lineage.append(ev_id)
                for cat in TELEMETRY_SERVICE_CATEGORY_MAP.get(val, []):
                    if cat not in promoted_categories:
                        promoted_categories.append(cat)
            elif ct == "LOGSOURCE" and val:
                if val not in promoted_categories:
                    promoted_categories.append(val)
                if ev_id and ev_id not in telemetry_lineage:
                    telemetry_lineage.append(ev_id)

    for item in telemetry_pool:
        eid = str(getattr(item, "evidence_id", "") or (item.get("evidence_id") if isinstance(item, dict) else ""))
        txt = " ".join(
            str(getattr(item, f, "") or (item.get(f) if isinstance(item, dict) else "") or "")
            for f in ("normalized_value", "raw_value", "context")
        )
        for m in TELEMETRY_SERVICE_RE.findall(txt):
            svc = m.strip().lower()
            norm_svc = "powershell" if "powershell" in svc or "scriptblock" in svc else ("security" if "security" in svc else svc)
            if norm_svc not in promoted_services:
                promoted_services.append(norm_svc)
            if eid and eid not in telemetry_lineage:
                telemetry_lineage.append(eid)
            for cat in TELEMETRY_SERVICE_CATEGORY_MAP.get(svc, TELEMETRY_SERVICE_CATEGORY_MAP.get(norm_svc, [])):
                if cat not in promoted_categories:
                    promoted_categories.append(cat)
        for m in LOGSOURCE_TOKEN_RE.findall(txt):
            cat = m.strip().lower()
            if cat not in promoted_categories:
                promoted_categories.append(cat)
            if eid and eid not in telemetry_lineage:
                telemetry_lineage.append(eid)

    existing_ls = [str(x).strip().lower() for x in (det.get("required_log_sources") or []) if str(x).strip()]
    req_ls = list(dict.fromkeys(existing_ls + promoted_categories))
    det["required_log_sources"] = req_ls
    det["compatible_services"] = list(dict.fromkeys(promoted_services))
    if m3_kg_telemetry_records:
        det["m3_kg_telemetry_records"] = m3_kg_telemetry_records

    # Populate category_allowed_fields ONLY from authoritative SIGMA_SCHEMA_FIELDS (never copy into required_fields)
    allowed_map: Dict[str, List[str]] = {}
    for cat in req_ls:
        if cat in SIGMA_SCHEMA_FIELDS:
            allowed_map[cat] = sorted(SIGMA_SCHEMA_FIELDS[cat])
    for svc in promoted_services:
        if svc in SIGMA_SCHEMA_FIELDS and svc not in allowed_map:
            allowed_map[svc] = sorted(SIGMA_SCHEMA_FIELDS[svc])
    det["category_allowed_fields"] = allowed_map
    det["telemetry_schema_provenance"] = build_telemetry_provenance_record(
        promoted_services=promoted_services,
        promoted_categories=promoted_categories,
        evidence_lineage=telemetry_lineage,
    )

    # A5: Hydrate grounded_attacks ONLY with exact technique identity in evidence + MITRE authority metadata
    m_svc = mitre_service
    if m_svc is None:
        try:
            m_svc = MITREAttackService()
        except Exception:
            m_svc = None

    admitted_ids = {e.evidence_id for e in ctx.evidence_items}
    existing_att = {str(a.get("attack_id") or "").upper() for a in ctx.grounded_attacks if a.get("attack_id")}
    hydrated_attacks = list(ctx.grounded_attacks)
    for tid in det.get("attack_techniques") or []:
        tid_u = str(tid).strip().upper()
        if not ATTACK_ID_RE.match(tid_u) or tid_u in existing_att:
            continue
        supporting_evs = [
            e.evidence_id for e in ctx.evidence_items
            if e.evidence_id in admitted_ids and tid_u in f"{e.normalized_value or ''} {e.raw_value or ''} {e.context or ''}".upper()
        ]
        if not supporting_evs:
            continue
        auth_meta = None
        if m_svc is not None:
            try:
                auth_meta = m_svc.get_technique(tid_u)
            except Exception:
                auth_meta = None
        hydrated_attacks.append({
            "attack_id": tid_u,
            "technique_name": (auth_meta or {}).get("name"),
            "mitre_authority_verified": auth_meta is not None,
            "supporting_evidence_ids": supporting_evs,
            "authority_scope": "TECHNIQUE_IDENTITY_ONLY_NOT_INCIDENT_RELEVANCE",
        })
        existing_att.add(tid_u)
    ctx.grounded_attacks = hydrated_attacks

    # A1: Strict grounding readiness — COMPLETE requires admitted SUPPORTED atomic predicates with traceable provenance
    supported_atomic_predicates: List[Dict[str, Any]] = []
    if grounding_result:
        for pv in grounding_result.get("predicate_validations") or []:
            ev_id = str(pv.get("evidence_id") or "")
            if ev_id not in base_ev_ids:
                continue
            for ap in pv.get("atomic_predicates") or []:
                if ap.get("status") == "SUPPORTED" and ap.get("epistemic_mode") == "OBSERVED_INCIDENT":
                    supported_atomic_predicates.append(ap)

    has_admitted_atomic = len(supported_atomic_predicates) > 0
    req_fields = list(det.get("required_fields") or [])
    missing_reasons: List[str] = []
    if not req_ls:
        missing_reasons.append("NO_INCIDENT_TELEMETRY_LOG_SOURCE_GROUNDED")
    if not req_fields:
        missing_reasons.append("NO_GROUNDED_REQUIRED_FIELDS")
    if not has_admitted_atomic:
        missing_reasons.append("NO_ADMITTED_OBSERVED_ATOMIC_PREDICATES")
    if not ctx.grounded_attacks and (det.get("attack_techniques") or []):
        missing_reasons.append("UNHYDRATED_ATTACK_TECHNIQUE_REFERENCES")

    if req_ls and req_fields and has_admitted_atomic:
        g_status = "COMPLETE"
    elif req_ls and allowed_map:
        g_status = "SCHEMA_ONLY_NO_ATOMIC_PREDICATES"
    else:
        g_status = "INSUFFICIENT_TELEMETRY"

    det["grounding_completeness"] = {
        "status": g_status,
        "schema_compatible": bool(req_ls and allowed_map),
        "predicate_supported": has_admitted_atomic,
        "incident_applicable": has_admitted_atomic,
        "replay_effectiveness": "NOT_EVALUATED",
        "required_log_sources_count": len(req_ls),
        "required_fields_count": len(req_fields),
        "admitted_atomic_predicates_count": len(supported_atomic_predicates),
        "category_allowed_fields_count": len(allowed_map),
        "missing_data_reasons": missing_reasons,
    }
    ctx.detection_context = det
    return ctx


def canonicalize_recovery_v2_aliases(
    spec: DetectionSpecification,
    context: DetectionGenerationContext,
) -> Tuple[DetectionSpecification, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """A3: Deterministic, semantically-equivalent Sigma category/field alias canonicalization without global fallback."""
    new = spec.model_copy(deep=True)
    applied: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    det = context.detection_context or {}
    req_ls = {str(x).lower() for x in (det.get("required_log_sources") or [])}
    allowed_by_cat: Dict[str, Set[str]] = {
        k.lower(): set(v) for k, v in (det.get("category_allowed_fields") or {}).items()
    }

    raw_cat = (new.log_source.category or "").strip().lower()
    if raw_cat in CANONICAL_LOGSOURCE_ALIASES:
        mapped_cat = CANONICAL_LOGSOURCE_ALIASES[raw_cat]
        if mapped_cat in req_ls:
            applied.append({
                "type": "CANONICALIZE_LOGSOURCE_ALIAS",
                "target": "log_source.category",
                "before": new.log_source.category,
                "after": mapped_cat,
                "basis": "deterministic Sigma logsource alias supported by required_log_sources",
            })
            new.log_source.category = mapped_cat
            raw_cat = mapped_cat
        else:
            rejected.append({
                "type": "CANONICALIZE_LOGSOURCE_ALIAS",
                "target": "log_source.category",
                "before": new.log_source.category,
                "candidate": mapped_cat,
                "reason": "CATEGORY_NOT_SUPPORTED_BY_INCIDENT_CONTEXT",
            })

    # A3: Do NOT fall back to unrestricted global SIGMA_SCHEMA_FIELDS when incident context lacks the category
    cat_fields = allowed_by_cat.get(raw_cat, set())
    if cat_fields:
        ci_map = {f.lower(): f for f in cat_fields}
        for coll, idattr in ((new.selection_conditions, "selection_id"), (new.filters, "filter_id")):
            for item in coll:
                f_low = item.field.strip().lower()
                canon = None
                if item.field not in cat_fields:
                    if f_low in ci_map:
                        canon = ci_map[f_low]
                    elif f_low in CANONICAL_FIELD_ALIASES and CANONICAL_FIELD_ALIASES[f_low] in cat_fields:
                        canon = CANONICAL_FIELD_ALIASES[f_low]
                if canon and canon != item.field:
                    applied.append({
                        "type": "CANONICALIZE_FIELD_ALIAS",
                        "target": getattr(item, idattr),
                        "before": item.field,
                        "after": canon,
                        "basis": f"unambiguous Sigma field in context-supported category '{raw_cat}'",
                    })
                    item.field = canon

        new_req = []
        for rf in new.required_fields:
            rf_low = rf.strip().lower()
            if rf in cat_fields:
                cand_rf = rf
            elif rf_low in ci_map:
                cand_rf = ci_map[rf_low]
            elif rf_low in CANONICAL_FIELD_ALIASES and CANONICAL_FIELD_ALIASES[rf_low] in cat_fields:
                cand_rf = CANONICAL_FIELD_ALIASES[rf_low]
            else:
                cand_rf = rf
            if cand_rf not in new_req:
                new_req.append(cand_rf)
        if new_req != list(new.required_fields):
            applied.append({
                "type": "CANONICALIZE_REQUIRED_FIELDS",
                "target": "required_fields",
                "before": list(new.required_fields),
                "after": new_req,
                "basis": f"canonical Sigma fields for '{raw_cat}'",
            })
            new.required_fields = new_req

    return new, applied, rejected


def run_recovery_v2_reprocess(
    *,
    ticket: Any,
    spec: Optional[DetectionSpecification],
    context: DetectionGenerationContext,
    grounding_result: Dict[str, Any],
    require_incident_applicability: bool = True,
    c0_service: Optional[IntegrationPreflightServiceC0] = None,
    compiler: Optional[DeterministicSigmaCompiler] = None,
    pysigma_adapter: Optional[PySigmaAdapter] = None,
) -> Dict[str, Any]:
    """Execute Recovery V2.1 deterministic revision + full real C0/Validator/Compiler/PySigma gates (A4, A6)."""
    c0 = c0_service or IntegrationPreflightServiceC0()
    comp = compiler or DeterministicSigmaCompiler()
    pysig = pysigma_adapter or PySigmaAdapter()

    # A6: Distinguish MISSING_OR_MALFORMED_DRAFT from deliberate MODEL_ABSTENTION
    if spec is None:
        return {
            "status": "MISSING_OR_MALFORMED_DRAFT",
            "pre_revision": {"status": "MISSING_OR_MALFORMED_DRAFT", "c0": None, "spec_validator": None},
            "attempted_repairs": [],
            "rejected_repairs": [],
            "rolled_back_repairs": [],
            "repairs": [],
            "revised_spec": None,
            "post_revision": {"status": "MISSING_OR_MALFORMED_DRAFT", "c0": None, "spec_validator": None},
            "compiler_invoked": False,
            "sigma_compilation": None,
            "pysigma_validation": None,
        }

    if not spec.selection_conditions:
        return {
            "status": "MODEL_ABSTENTION",
            "pre_revision": {"status": "MODEL_ABSTENTION", "c0": None, "spec_validator": None},
            "attempted_repairs": [],
            "rejected_repairs": [],
            "rolled_back_repairs": [],
            "repairs": [],
            "revised_spec": None,
            "post_revision": {"status": "MODEL_ABSTENTION", "c0": None, "spec_validator": None},
            "compiler_invoked": False,
            "sigma_compilation": None,
            "pysigma_validation": None,
        }

    # Pre-revision real gates
    pre_c0 = c0.verify_proposed_detection_spec(
        ticket, grounding_result, spec, require_incident_applicability=require_incident_applicability
    )
    pre_val = validate_spec(spec, context)
    pre_rev = {
        "draft_sha256": draft_sha256(spec),
        "c0_accepted": bool(pre_c0.get("accepted")),
        "c0_status": pre_c0.get("status"),
        "c0_violations": list(pre_c0.get("violations") or []),
        "spec_validator_status": pre_val.get("status"),
        "spec_validator_messages": list(pre_val.get("messages") or []),
    }

    attempted_repairs: List[Dict[str, Any]] = []
    rejected_repairs: List[Dict[str, Any]] = []
    rolled_back_repairs: List[Dict[str, Any]] = []
    applied_repairs: List[Dict[str, Any]] = []

    cur_spec, alias_applied, alias_rejected = canonicalize_recovery_v2_aliases(spec, context)
    attempted_repairs.extend(alias_applied)
    attempted_repairs.extend(alias_rejected)
    applied_repairs.extend(alias_applied)
    rejected_repairs.extend(alias_rejected)

    post_alias_val = validate_spec(cur_spec, context)
    orch = RevisionOrchestrator(policy="R1_SINGLE_REVISION")
    rev_res = orch.run(cur_spec, context, post_alias_val)
    candidate_spec = rev_res.get("final_spec") or cur_spec
    rev_tx: List[Dict[str, Any]] = []
    for att in rev_res.get("attempts") or []:
        rev_tx.extend(att.get("transformations") or [])
    attempted_repairs.extend(rev_tx)

    # A4: Protect essential selections, filters, condition references, and detection objective against partial deletion/broadening
    disallowed_hit = [t for t in rev_tx if t.get("type") in _DISALLOWED_REPAIR_TYPES]
    if (
        disallowed_hit
        or len(candidate_spec.selection_conditions) < len(cur_spec.selection_conditions)
        or len(candidate_spec.filters) < len(cur_spec.filters)
    ):
        rolled_back_repairs.extend(rev_tx)
        rolled_back_repairs.append({
            "type": "ROLLBACK_SEMANTIC_PRESERVATION_GUARD",
            "target": "selection_conditions/filters/citations",
            "basis": "partial predicate deletion, broadening, or lexical citation reassignment blocked",
        })
        revised_spec = cur_spec
    else:
        applied_repairs.extend(rev_tx)
        revised_spec = candidate_spec

    # Post-revision real gates (never weakened)
    post_c0 = c0.verify_proposed_detection_spec(
        ticket, grounding_result, revised_spec, require_incident_applicability=require_incident_applicability
    )
    post_val = validate_spec(revised_spec, context)
    post_rev = {
        "draft_sha256": draft_sha256(revised_spec),
        "c0_accepted": bool(post_c0.get("accepted")),
        "c0_status": post_c0.get("status"),
        "c0_violations": list(post_c0.get("violations") or []),
        "spec_validator_status": post_val.get("status"),
        "spec_validator_messages": list(post_val.get("messages") or []),
        "incident_applicable": bool(post_c0.get("incident_applicable", False)),
    }

    eligible = bool(post_c0.get("accepted")) and post_val.get("status") == ValidationStatus.VERIFIED.value
    sigma_res_dict: Optional[Dict[str, Any]] = None
    pysig_res_dict: Optional[Dict[str, Any]] = None
    final_status = "VERIFICATION_REJECTED"

    if eligible:
        revised_spec.validation_status = ValidationStatus.VERIFIED
        revised_spec.validation_messages = list(post_val.get("messages") or [])
        revised_spec.validated_confidence = post_val.get("validated_confidence")
        comp_res = comp.compile(revised_spec, context)
        sigma_res_dict = comp_res.model_dump() if hasattr(comp_res, "model_dump") else dict(comp_res)
        yaml_text = getattr(comp_res, "yaml_rule", None) or getattr(comp_res, "sigma_yaml", None)
        if comp_res.status == SigmaCompilationStatus.COMPILED and yaml_text:
            pysig_res = pysig.analyze_yaml(yaml_text)
            parse_st = str(getattr(pysig_res.pysigma_parse_status, "value", pysig_res.pysigma_parse_status)).upper()
            cond_st = str(getattr(pysig_res.condition_validation_status, "value", pysig_res.condition_validation_status)).upper()
            core_st = str(getattr(pysig_res.core_validator_status, "value", pysig_res.core_validator_status)).upper()
            # A6: Include core_validator_status and all applicable pySigma requirements
            passed = (
                len(pysig_res.errors) == 0
                and parse_st in ("PASS", "PASSED", "VALID")
                and cond_st in ("PASS", "PASSED", "VALID")
                and core_st in ("PASS", "PASSED", "VALID")
            )
            pysig_res_dict = {
                "passed": passed,
                "pysigma_parse_status": parse_st,
                "condition_validation_status": cond_st,
                "core_validator_status": core_st,
                "errors": [str(e) for e in pysig_res.errors],
                "warnings": [str(w) for w in pysig_res.warnings],
            }
            if not passed:
                final_status = "SIGMA_VALIDATION_FAILED"
            elif require_incident_applicability and bool(post_c0.get("incident_applicable")):
                final_status = "VERIFIED_AND_COMPILED"
            else:
                final_status = "REFERENCE_GROUNDED_VERIFIED"
        else:
            final_status = "COMPILATION_FAILED"

    return {
        "status": final_status,
        "pre_revision": pre_rev,
        "attempted_repairs": attempted_repairs,
        "rejected_repairs": rejected_repairs,
        "rolled_back_repairs": rolled_back_repairs,
        "repairs": applied_repairs,
        "post_revision": post_rev,
        "revised_spec": revised_spec.model_dump(),
        "compiler_invoked": eligible,
        "sigma_compilation": sigma_res_dict,
        "pysigma_validation": pysig_res_dict,
    }
