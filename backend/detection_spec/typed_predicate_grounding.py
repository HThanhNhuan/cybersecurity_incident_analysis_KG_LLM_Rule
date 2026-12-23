"""AW09-WP02A.5-A5.4 — Typed Detection Predicate Grounding & KG Contribution Verification.

Offline consumer of A5.3-R2 fusion outputs enforcing:
- D1: Fail-closed fusion consumer preflight (epistemic, lineage, and record consistency).
- D2: Typed detection support model (7 component types).
- D3: Authoritative Sigma schema, telemetry, field, operator, value, and condition grounding.
- D4: Structured predicate validation with conservative abstention (never fabricates RULE_READY).
- D5: Auditable KG relationship utilization & component attribution.
- D8: Offline context adapter preserving lifecycle honesty (serialized_to_llm=False).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.detection_spec_models import SelectionOperator
from backend.graph.graph_schema import EvidenceNode, GraphScope, KGEdge
from backend.graph.knowledge_graph_builder import EvaluationLabelStore, RuntimeKnowledgeGraph
from backend.rule_generation.sigma_compiler import SUPPORTED_OPERATOR_MAP
from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence
from backend.tickets.enrichment.behavioral_entity_linker import _scan_forbidden_keys_recursive


class TypedComponentType(str, Enum):
    ATTACK_TECHNIQUE = "ATTACK_TECHNIQUE"
    LOGSOURCE = "LOGSOURCE"
    TELEMETRY_SOURCE = "TELEMETRY_SOURCE"
    DETECTION_FIELD = "DETECTION_FIELD"
    OPERATOR = "OPERATOR"
    VALUE = "VALUE"
    DETECTION_CONDITION = "DETECTION_CONDITION"


class PredicateValidationStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    REFERENCE_GUIDANCE_ONLY = "REFERENCE_GUIDANCE_ONLY"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    INCOMPLETE_SUPPORT = "INCOMPLETE_SUPPORT"
    INCOMPATIBLE_SCHEMA = "INCOMPATIBLE_SCHEMA"
    CONTRADICTED = "CONTRADICTED"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_EVALUATED = "NOT_EVALUATED"


ALLOWED_EVIDENCE_ROLES: Set[str] = {"observation", "source_claim", "reference_knowledge", "derived"}

# Authoritative Sigma schema field allowlist by logsource category/service (D3.2/D3.3)
SIGMA_SCHEMA_FIELDS: Dict[str, Set[str]] = {
    "process_creation": {"Image", "OriginalFileName", "CommandLine", "ParentImage", "ParentCommandLine", "User", "IntegrityLevel", "CurrentDirectory", "EventID"},
    "file_event": {"TargetFilename", "Image", "CreationUtcTime", "EventID"},
    "registry_event": {"TargetObject", "Details", "Image", "EventType", "EventID"},
    "dns_query": {"QueryName", "QueryStatus", "QueryResults", "Image", "EventID"},
    "network_connection": {"DestinationIp", "DestinationPort", "DestinationHostname", "SourceIp", "SourcePort", "Protocol", "Initiated", "Image", "EventID"},
    "process_access": {"SourceImage", "TargetImage", "GrantedAccess", "CallTrace", "EventID"},
    "sysmon": {"Image", "CommandLine", "ParentImage", "ParentCommandLine", "TargetFilename", "TargetObject", "QueryName", "DestinationIp", "SourceIp", "GrantedAccess", "EventID"},
    "powershell": {"ScriptBlockText", "Payload", "ContextInfo", "HostApplication", "EventID"},
    "ps_script": {"ScriptBlockText", "Path", "EventID"},
    "security": {"EventID", "SubjectUserName", "TargetUserName", "ProcessName", "CommandLine"},
}

LOGSOURCE_PLATFORM_MAP: Dict[str, Set[str]] = {
    "process_creation": {"Windows", "Linux", "macOS"},
    "file_event": {"Windows", "Linux", "macOS"},
    "registry_event": {"Windows"},
    "dns_query": {"Windows", "Linux", "macOS"},
    "network_connection": {"Windows", "Linux", "macOS"},
    "process_access": {"Windows"},
    "sysmon": {"Windows", "Linux"},
    "powershell": {"Windows"},
    "ps_script": {"Windows"},
    "security": {"Windows"},
}

FIELD_TOKEN_RE = re.compile(
    r"\b(CommandLine|ParentImage|ParentCommandLine|Image|TargetFilename|TargetObject|QueryName|GrantedAccess|DestinationIp|SourceIp|ScriptBlockText|EventID|SourceImage|TargetImage|Details)\b"
)
LOGSOURCE_TOKEN_RE = re.compile(
    r"\b(process_creation|file_event|registry_event|dns_query|network_connection|process_access|ps_script)\b",
    re.IGNORECASE,
)
TELEMETRY_SERVICE_RE = re.compile(
    r"\b(sysmon|powershell\s+logsource|scriptblock\s+logging|windows\s+security|auditd)\b",
    re.IGNORECASE,
)
NEGATION_CLAUSE_RE = re.compile(
    r"\b(?:no|not|never|without|unavailable|missing|disabled|do not|does not|don't|doesn't|not recommended|ruled out|false positive)\b",
    re.IGNORECASE,
)
DOC_OR_INSTALLED_MENTION_RE = re.compile(
    r"\b(?:is a label in|documentation|is installed|installed on|asset list|inventory|catalog|for example|tabletop)\b",
    re.IGNORECASE,
)
OPERATOR_CUE_MAP: List[Tuple[re.Pattern, SelectionOperator]] = [
    (re.compile(r"\bcontains\b", re.IGNORECASE), SelectionOperator.CONTAINS),
    (re.compile(r"\bstartswith\b|\bstarts with\b", re.IGNORECASE), SelectionOperator.STARTSWITH),
    (re.compile(r"\bendswith\b|\bends with\b", re.IGNORECASE), SelectionOperator.ENDSWITH),
    (re.compile(r"\bregex\b|\bmatches pattern\b", re.IGNORECASE), SelectionOperator.REGEX),
    (re.compile(r"\bequals\b|=", re.IGNORECASE), SelectionOperator.EQUALS),
]
ATTACK_ID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
CONST_VALUE_RE = re.compile(
    r"(?:CommandLine|Image|ParentImage|TargetFilename|TargetObject|QueryName|GrantedAccess|ScriptBlockText|EventID)\s*(?:contains|equals|=|:)\s*['\"]?([A-Za-z0-9_.\-\\/:]+)['\"]?",
    re.IGNORECASE,
)


def _split_clauses(text: str) -> List[str]:
    return [c.strip() for c in re.split(r"[\r\n]+|(?<=[!?;])\s+|\.(?=\s+|$)", text or "") if c.strip()]


def _extract_ticket_fps(ticket: Any) -> Tuple[str, Dict[str, str], Optional[str], Optional[str]]:
    if isinstance(ticket, dict):
        tid = str(ticket.get("ticket_id") or "")
        title = str(ticket.get("title") or "")
        body = str(ticket.get("description") or ticket.get("raw_text") or ticket.get("raw_content") or "")
        nmeta = ticket.get("normalization_metadata") or {}
    else:
        tid = str(getattr(ticket, "ticket_id", None) or "")
        title = str(getattr(ticket, "title", None) or "")
        body = str(getattr(ticket, "description", None) or getattr(ticket, "raw_text", None) or getattr(ticket, "raw_content", None) or "")
        nmeta = getattr(ticket, "normalization_metadata", None) or {}
    fps = {
        "title_sha256": hashlib.sha256(title.encode("utf-8")).hexdigest(),
        "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    platform = nmeta.get("platform") if isinstance(nmeta, dict) else None
    telemetry_src = (nmeta.get("telemetry_source") or nmeta.get("log_source")) if isinstance(nmeta, dict) else None
    return tid, fps, platform, telemetry_src


class TypedPredicateGroundingService:
    """Offline A5.4 consumer preflight, typed component grounding, and predicate validation."""

    def preflight_validate(
        self,
        ticket: Any,
        fusion_result: Dict[str, Any],
        *,
        a52_r2_result: Optional[Dict[str, Any]] = None,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        evidence_catalog: Optional[Dict[str, Any]] = None,
        enable_graph_arm: bool = True,
    ) -> Dict[str, Any]:
        """Checkpoint D1: Fail-closed preflight across ticket, A5.2-R2 lineage, and selected evidence."""
        for name, obj in [("ticket", ticket), ("fusion_result", fusion_result), ("a52_r2_result", a52_r2_result), ("runtime_graph", runtime_graph), ("evidence_catalog", evidence_catalog)]:
            if isinstance(obj, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore is forbidden in TypedPredicateGroundingService ({name}).")
        _scan_forbidden_keys_recursive(ticket if isinstance(ticket, dict) else (ticket.model_dump() if hasattr(ticket, "model_dump") else {}))
        _scan_forbidden_keys_recursive(fusion_result)

        tid, fps, _, _ = _extract_ticket_fps(ticket)
        if not tid:
            raise ValueError("MISSING_TICKET_ID: ticket_id required for D1 preflight.")

        f_tid = (fusion_result.get("source_ticket_identity") or {}).get("ticket_id")
        if f_tid != tid:
            raise ValueError(f"TICKET_ID_MISMATCH: ticket={tid!r}, fusion={f_tid!r}")
        f_fps = fusion_result.get("source_text_fingerprints") or {}
        if not f_fps.get("title_sha256") or not f_fps.get("body_sha256"):
            raise ValueError("MISSING_FUSION_FINGERPRINTS: fusion_result missing SHA-256 fingerprints.")
        if f_fps["title_sha256"] != fps["title_sha256"] or f_fps["body_sha256"] != fps["body_sha256"]:
            raise ValueError("TICKET_FINGERPRINT_MISMATCH: fusion_result fingerprints do not match ticket.")

        # D1.3: M2 (no-KG arm) must NOT consume graph-specific metadata or KG_ONLY items
        if not enable_graph_arm:
            kg_proj = str(fusion_result.get("kg_projection") or "disabled").lower()
            if kg_proj not in ("disabled", "none", ""):
                raise ValueError(f"NO_KG_ARM_CONTAMINATION: M2 fusion_result has kg_projection={kg_proj!r}.")
            for rec in fusion_result.get("selected_records") or []:
                if rec.get("origin") == "KG_ONLY" or rec.get("effective_graph_support"):
                    raise ValueError(f"NO_KG_ARM_CONTAMINATION: M2 selected graph-derived record '{rec.get('evidence_id')}'.")

        # D1.2: Validate A5.2-R2 seeds & paths when graph arm enabled
        rejected_seeds: Set[str] = set()
        eligible_starts: Set[str] = set()
        if enable_graph_arm and a52_r2_result is not None:
            r2_fps = a52_r2_result.get("source_text_fingerprints") or {}
            if r2_fps.get("title_sha256") != fps["title_sha256"] or r2_fps.get("body_sha256") != fps["body_sha256"]:
                raise ValueError("TICKET_FINGERPRINT_MISMATCH: A5.2-R2 fingerprints do not match ticket.")
            if runtime_graph is not None and isinstance(runtime_graph.stats, dict) and runtime_graph.stats.get("kg_projection"):
                if a52_r2_result.get("kg_projection") != runtime_graph.stats["kg_projection"]:
                    raise ValueError("KG_PROJECTION_MISMATCH: A5.2-R2 projection contradicts runtime_graph.")

            sr = a52_r2_result.get("seed_resolution") or {}
            for rej in sr.get("rejected_observable_seeds") or []:
                if rej.get("evidence_node_id"):
                    rejected_seeds.add(rej["evidence_node_id"])
            for nid in (a52_r2_result.get("conflicted_abstained_node_ids") or []):
                rejected_seeds.add(nid)
            eligible_starts = (
                (set(sr.get("eligible_behavioral_seeds") or []) & set(sr.get("resolved_behavioral_seeds") or []))
                | (set(sr.get("eligible_observable_seeds") or []) & set(sr.get("resolved_observable_seeds") or []))
            ) - rejected_seeds

        # D1.1 & D1.3: Verify each selected record independently
        admitted_records: List[Dict[str, Any]] = []
        blocked_records: List[Dict[str, Any]] = []
        for rec in fusion_result.get("selected_records") or []:
            ev_id = str(rec.get("evidence_id") or "")
            role = str(rec.get("evidence_role") or "").strip().lower()
            src = str(rec.get("source") or "").strip()
            if not role or role not in ALLOWED_EVIDENCE_ROLES:
                blocked_records.append({"evidence_id": ev_id, "reason": "UNKNOWN_OR_INVALID_EVIDENCE_ROLE"})
                continue
            if not src:
                blocked_records.append({"evidence_id": ev_id, "reason": "MISSING_SOURCE_PROVENANCE"})
                continue

            # Cross-check against evidence_catalog & runtime_graph for contradictions
            ev_node = (runtime_graph.evidence_by_id.get(ev_id) or runtime_graph.get_node(f"evidence:{ev_id}")) if runtime_graph else None
            cat_rec = evidence_catalog.get(ev_id) if evidence_catalog else None
            if cat_rec is not None:
                cdict = dict(cat_rec) if isinstance(cat_rec, dict) else cat_rec.model_dump()
                if is_prohibited_runtime_evidence(cdict, strict_role_and_provenance=False):
                    blocked_records.append({"evidence_id": ev_id, "reason": "PROHIBITED_RUNTIME_EVIDENCE"})
                    continue
                if cdict.get("raw_value") and rec.get("raw_value") and str(cdict["raw_value"]) != str(rec["raw_value"]):
                    blocked_records.append({"evidence_id": ev_id, "reason": "CONTRADICTORY_EVIDENCE_CONTENT"})
                    continue
                if cdict.get("evidence_role") and str(cdict["evidence_role"]).lower() != role:
                    blocked_records.append({"evidence_id": ev_id, "reason": "CONTRADICTORY_EVIDENCE_ROLE"})
                    continue
            if isinstance(ev_node, EvidenceNode):
                if ev_node.evidence_role.lower() != role or ev_node.source != src:
                    blocked_records.append({"evidence_id": ev_id, "reason": "CONTRADICTORY_GRAPH_EVIDENCE_METADATA"})
                    continue

            # D1.2: If record claims graph support, verify seed & path against runtime_graph
            kg_lineage_ok = True
            kg_block_reason = None
            if enable_graph_arm and rec.get("effective_graph_support"):
                if runtime_graph is None or a52_r2_result is None:
                    kg_lineage_ok, kg_block_reason = False, "MISSING_RUNTIME_GRAPH_OR_LINEAGE"
                else:
                    paths = [p for p in (a52_r2_result.get("actual_evidence_paths") or []) if p.get("evidence_id") == ev_id]
                    if not paths:
                        kg_lineage_ok, kg_block_reason = False, "MISSING_ACTUAL_PATH"
                    else:
                        p = paths[0]
                        if p.get("originating_seed_id") not in eligible_starts:
                            kg_lineage_ok, kg_block_reason = False, "REJECTED_OR_NON_ELIGIBLE_SEED"
                        else:
                            for eid in p.get("edge_ids") or []:
                                edge = runtime_graph.edges.get(eid)
                                if edge is None or edge.graph_scope == GraphScope.EVALUATION_ONLY or not edge.is_traversable:
                                    kg_lineage_ok, kg_block_reason = False, "INVALID_OR_PROHIBITED_GRAPH_EDGE"
                                    break

            if rec.get("origin") == "KG_ONLY" and not kg_lineage_ok:
                blocked_records.append({"evidence_id": ev_id, "reason": kg_block_reason or "INVALID_KG_LINEAGE"})
                continue

            # Resolve canonical text safely
            ev_text = ""
            if isinstance(ev_node, EvidenceNode):
                ev_text = f"{ev_node.raw_value or ''} {ev_node.context or ''}".strip()
            elif cat_rec is not None:
                cdict = dict(cat_rec) if isinstance(cat_rec, dict) else cat_rec.model_dump()
                ev_text = f"{cdict.get('raw_value', '')} {cdict.get('context', '')}".strip()
            else:
                ev_text = str(rec.get("raw_value") or rec.get("context") or "")

            admitted_records.append({
                **rec,
                "epistemic_status": (
                    "REFERENCE_GUIDANCE"
                    if role == "reference_knowledge"
                    else ("SOURCE_CLAIM" if role == "source_claim" else "OBSERVED_INCIDENT")
                ),
                "verified_graph_support": bool(enable_graph_arm and rec.get("effective_graph_support") and kg_lineage_ok),
                "canonical_text": ev_text,
            })

        return {
            "preflight_passed": True,
            "ticket_id": tid,
            "ticket_fingerprints": fps,
            "admitted_records": admitted_records,
            "blocked_records": blocked_records,
        }

    def ground_typed_detection_support(
        self,
        ticket: Any,
        fusion_result: Dict[str, Any],
        *,
        a52_r2_result: Optional[Dict[str, Any]] = None,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        evidence_catalog: Optional[Dict[str, Any]] = None,
        enable_graph_arm: bool = True,
    ) -> Dict[str, Any]:
        """Checkpoints D1-D5 & D8: Preflight -> Typed Component Support -> Compatibility -> Predicate Validation -> Context Adapter."""
        tid, fps, inc_platform, inc_telemetry = _extract_ticket_fps(ticket)
        preflight = self.preflight_validate(
            ticket, fusion_result, a52_r2_result=a52_r2_result,
            runtime_graph=runtime_graph, evidence_catalog=evidence_catalog,
            enable_graph_arm=enable_graph_arm,
        )

        support_records: List[Dict[str, Any]] = []
        unsupported_records: List[Dict[str, Any]] = list(preflight["blocked_records"])
        telemetry_checks: List[Dict[str, Any]] = []
        predicate_validations: List[Dict[str, Any]] = []
        kg_contributions: List[Dict[str, Any]] = []

        def _add_support(ctype: TypedComponentType, val: str, rec: Dict[str, Any], *, span: str, status: PredicateValidationStatus, reason: str, schema_ctx: Dict[str, Any], missing: Optional[List[str]] = None) -> str:
            ev_id_s = rec["evidence_id"]
            sid = f"sup:{ctype.value.lower()}:{hashlib.sha256(f'{ctype.value}|{val}|{ev_id_s}'.encode()).hexdigest()[:12]}"
            support_records.append({
                "support_id": sid,
                "component_type": ctype.value,
                "canonical_value": val,
                "supporting_evidence_ids": [rec["evidence_id"]],
                "source_record_ids": [rec.get("source_record_id")] if rec.get("source_record_id") else [],
                "source_provenance": {"source": rec.get("source"), "evidence_role": rec.get("evidence_role")},
                "supporting_text_span": span,
                "schema_context": schema_ctx,
                "graph_path": (rec.get("path_record") or {}).get("edge_ids") if rec.get("verified_graph_support") else None,
                "original_evidence_role": rec.get("evidence_role"),
                "epistemic_mode": rec["epistemic_status"],
                "grounding_status": status.value,
                "validation_reason": reason,
                "missing_or_conflicting_info": missing or [],
            })
            return sid

        # Ground incident observables directly from ticket (D3.5)
        raw_obs = ticket.get("observables", []) if isinstance(ticket, dict) else (getattr(ticket, "observables", []) or [])
        for obs in raw_obs:
            is_d = isinstance(obs, dict)
            role_raw = (obs.get("role") if is_d else getattr(obs, "role", "INDICATOR")) or "INDICATOR"
            role_str = str(getattr(role_raw, "value", role_raw)).upper()
            val = str((obs.get("normalized_value") if is_d else getattr(obs, "normalized_value", None)) or (obs.get("raw_value") if is_d else getattr(obs, "raw_value", None)) or "").strip()
            if val and role_str in ("INDICATOR", "DERIVED_INDICATOR"):
                oid = f"sup:value:obs:{hashlib.sha256(val.encode()).hexdigest()[:12]}"
                support_records.append({
                    "support_id": oid,
                    "component_type": TypedComponentType.VALUE.value,
                    "canonical_value": val,
                    "supporting_evidence_ids": [],
                    "source_record_ids": [],
                    "source_provenance": {"source": "ticket.observables", "role": role_str},
                    "supporting_text_span": val,
                    "schema_context": {"platform": inc_platform or "UNKNOWN"},
                    "graph_path": None,
                    "original_evidence_role": "incident_observable",
                    "epistemic_mode": "OBSERVED_INCIDENT_VALUE",
                    "grounding_status": PredicateValidationStatus.SUPPORTED.value,
                    "validation_reason": "Direct incident observable indicator.",
                    "missing_or_conflicting_info": [],
                })

        for rec in preflight["admitted_records"]:
            text = rec["canonical_text"]
            clauses = _split_clauses(text)
            is_ref = rec["epistemic_status"] == "REFERENCE_GUIDANCE"
            base_ok_status = PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY if is_ref else PredicateValidationStatus.SUPPORTED

            # Identify logsource / telemetry schemas in this evidence
            ev_logsource: Optional[str] = None
            ev_service: Optional[str] = None
            for cl in clauses:
                neg = bool(NEGATION_CLAUSE_RE.search(cl))
                ment = bool(DOC_OR_INSTALLED_MENTION_RE.search(cl))
                for m in LOGSOURCE_TOKEN_RE.findall(cl):
                    ls = m.lower()
                    if neg:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": ls, "status": PredicateValidationStatus.CONTRADICTED.value, "reason": "NEGATED_LOGSOURCE_GUIDANCE"})
                    elif ment:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": ls, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "PRODUCT_OR_DOC_MENTION_ONLY"})
                    else:
                        ev_logsource = ls
                        # D3.2: Check platform/telemetry compatibility
                        compat_status = base_ok_status
                        compat_reason = "Source-backed logsource category."
                        if inc_platform and inc_platform not in LOGSOURCE_PLATFORM_MAP.get(ls, set()):
                            compat_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA
                            compat_reason = f"Platform '{inc_platform}' incompatible with logsource '{ls}'."
                        elif inc_telemetry and inc_telemetry.lower() != ls and ls not in inc_telemetry.lower():
                            compat_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA
                            compat_reason = f"Incident telemetry '{inc_telemetry}' incompatible with '{ls}'."
                        telemetry_checks.append({"evidence_id": rec["evidence_id"], "logsource": ls, "incident_platform": inc_platform or "UNKNOWN", "incident_telemetry": inc_telemetry or "UNKNOWN", "status": compat_status.value})
                        _add_support(TypedComponentType.LOGSOURCE, ls, rec, span=cl, status=compat_status, reason=compat_reason, schema_ctx={"category": ls, "platform": inc_platform or "UNKNOWN"})

                for m in TELEMETRY_SERVICE_RE.findall(cl):
                    svc_name = m.lower()
                    if "sysmon" in svc_name:
                        svc_norm = "sysmon"
                    elif "powershell" in svc_name or "scriptblock" in svc_name:
                        svc_norm = "powershell"
                    elif "security" in svc_name:
                        svc_norm = "security"
                    else:
                        svc_norm = svc_name
                    if neg:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": svc_norm, "status": PredicateValidationStatus.CONTRADICTED.value, "reason": "NEGATED_TELEMETRY_SERVICE"})
                    elif ment:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": svc_norm, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "INSTALLED_PRODUCT_MENTION_ONLY"})
                    else:
                        ev_service = svc_norm
                        _add_support(TypedComponentType.TELEMETRY_SOURCE, svc_norm, rec, span=cl, status=base_ok_status, reason="Source-backed telemetry service.", schema_ctx={"service": svc_norm})

            schema_key = ev_logsource or ev_service

            # D3.1: ATT&CK techniques
            for cl in clauses:
                if NEGATION_CLAUSE_RE.search(cl):
                    continue
                for tid_hit in sorted({m.upper() for m in ATTACK_ID_RE.findall(cl)}):
                    _add_support(TypedComponentType.ATTACK_TECHNIQUE, tid_hit, rec, span=cl, status=PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY, reason="Authoritative ATT&CK reference.", schema_ctx={"schema": schema_key or "UNKNOWN"})

            # D3.3-D3.6: Fields, Operators, Values, Conditions
            fields_in_rec: List[str] = []
            ops_in_rec: List[str] = []
            vals_in_rec: List[str] = []

            for cl in clauses:
                neg = bool(NEGATION_CLAUSE_RE.search(cl))
                ment = bool(DOC_OR_INSTALLED_MENTION_RE.search(cl))
                for fld in sorted(set(FIELD_TOKEN_RE.findall(cl))):
                    if neg:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": fld, "status": PredicateValidationStatus.CONTRADICTED.value, "reason": "NEGATED_FIELD_GUIDANCE"})
                    elif ment:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": fld, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "FIELD_MENTION_WITHOUT_DETECTION_GUIDANCE"})
                    elif not schema_key:
                        _add_support(TypedComponentType.DETECTION_FIELD, fld, rec, span=cl, status=PredicateValidationStatus.INCOMPLETE_SUPPORT, reason="UNKNOWN_SCHEMA: no compatible logsource/service in evidence.", schema_ctx={"schema": "UNKNOWN"}, missing=["logsource_schema"])
                    elif fld not in SIGMA_SCHEMA_FIELDS.get(schema_key, set()):
                        _add_support(TypedComponentType.DETECTION_FIELD, fld, rec, span=cl, status=PredicateValidationStatus.INCOMPATIBLE_SCHEMA, reason=f"Field '{fld}' not supported by schema '{schema_key}'.", schema_ctx={"schema": schema_key})
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": fld, "status": PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value, "reason": f"Field '{fld}' incompatible with '{schema_key}'."})
                    else:
                        fields_in_rec.append(fld)
                        _add_support(TypedComponentType.DETECTION_FIELD, fld, rec, span=cl, status=base_ok_status, reason=f"Schema-compatible field under '{schema_key}'.", schema_ctx={"schema": schema_key})

                # Operators (D3.4: never create operator solely because field exists)
                if not neg and not ment:
                    for pat, sop in OPERATOR_CUE_MAP:
                        if pat.search(cl) and sop in SUPPORTED_OPERATOR_MAP:
                            ops_in_rec.append(sop.value)
                            _add_support(TypedComponentType.OPERATOR, sop.value, rec, span=cl, status=base_ok_status, reason="Supported Sigma operator.", schema_ctx={"schema": schema_key or "UNKNOWN"})

                    for cval in CONST_VALUE_RE.findall(cl):
                        vals_in_rec.append(cval)
                        _add_support(TypedComponentType.VALUE, cval, rec, span=cl, status=base_ok_status, reason="Source-backed detection constant.", schema_ctx={"schema": schema_key or "UNKNOWN"})

            # D4: Predicate validation (require schema + field + operator + value; never fabricate!)
            if schema_key and fields_in_rec and ops_in_rec and vals_in_rec:
                cond_str = " and ".join(f"{fields_in_rec[0]}|{ops_in_rec[0]}={vals_in_rec[0]}" for _ in [0])
                _add_support(TypedComponentType.DETECTION_CONDITION, "selection", rec, span=text[:180], status=base_ok_status, reason="Complete source-backed predicate components.", schema_ctx={"schema": schema_key})
                predicate_validations.append({
                    "evidence_id": rec["evidence_id"],
                    "logsource": schema_key,
                    "field": fields_in_rec[0],
                    "operator": ops_in_rec[0],
                    "value": vals_in_rec[0],
                    "condition": cond_str,
                    "status": base_ok_status.value,
                })
            elif schema_key or fields_in_rec:
                predicate_validations.append({
                    "evidence_id": rec["evidence_id"],
                    "logsource": schema_key,
                    "fields": fields_in_rec,
                    "operators": ops_in_rec,
                    "values": vals_in_rec,
                    "status": PredicateValidationStatus.PARTIALLY_SUPPORTED.value,
                    "abstention_reason": "INSUFFICIENT_PREDICATE_COMPONENTS_NO_FABRICATION",
                })

            # D5: Record grounded KG contribution if verified_graph_support
            if rec.get("verified_graph_support"):
                pr = rec.get("path_record") or {}
                kg_contributions.append({
                    "evidence_id": rec["evidence_id"],
                    "origin": rec.get("origin"),
                    "originating_seed": pr.get("originating_seed_id"),
                    "actual_path": pr.get("edge_ids"),
                    "relation_types": pr.get("relation_types"),
                    "flat_independently_supplies": rec.get("origin") == "DUAL_ORIGIN",
                    "genuinely_additional": rec.get("origin") == "KG_ONLY",
                    "target_components": [s["component_type"] for s in support_records if rec["evidence_id"] in s["supporting_evidence_ids"]],
                })

        return {
            "ticket_id": tid,
            "ticket_fingerprints": fps,
            "enable_graph_arm": enable_graph_arm,
            "preflight": {"admitted_count": len(preflight["admitted_records"]), "blocked_records": preflight["blocked_records"]},
            "telemetry_checks": telemetry_checks,
            "typed_support_records": support_records,
            "predicate_validations": predicate_validations,
            "unsupported_and_abstention_records": unsupported_records,
            "kg_contributions": kg_contributions,
            "context_adapter": {
                "selected_evidence_ids": [r["evidence_id"] for r in preflight["admitted_records"]],
                "typed_support_count": len(support_records),
                "fully_supported_predicates_count": sum(1 for p in predicate_validations if p["status"] in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value)),
                "partially_supported_predicates_count": sum(1 for p in predicate_validations if p["status"] == PredicateValidationStatus.PARTIALLY_SUPPORTED.value),
                "estimated_evidence_text_tokens": (fusion_result.get("budget_consumption") or {}).get("estimated_evidence_text_tokens"),
                "actual_serialized_context_tokens": None,
                "serialized_to_llm": False,
                "cited_in_output": False,
                "verified_contribution": False,
            },
        }
