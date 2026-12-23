"""AW09-WP02A.5-A5.4-R1 — Final Grounding Correctness & LLM Reasoning Boundary.

Preserves A5.4 (typed_predicate_grounding.py) as versioned baseline while resolving:
- F01: Atomic field-operator-value tuple binding (no cross-clause list recombination).
- F02: Compatibility & epistemic status propagation (incompatible schema invalidates predicates;
       reference/source_claim/derived never promoted to incident-verified actionable predicates).
- F03: Quoted value preservation & boolean AND/OR/NOT condition semantics.
- F04: Strict consumer lineage, canonical catalog hydration, and strict M2 no-graph isolation.
- F05: Pre-generation grounding bundle (narrative reference eligible) + post-generation
       DetectionSpecification verification adapter.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.detection_spec_models import SelectionOperator
from backend.detection_spec.typed_predicate_grounding import (
    ALLOWED_EVIDENCE_ROLES,
    ATTACK_ID_RE,
    DOC_OR_INSTALLED_MENTION_RE,
    LOGSOURCE_PLATFORM_MAP,
    LOGSOURCE_TOKEN_RE,
    NEGATION_CLAUSE_RE,
    PredicateValidationStatus,
    SIGMA_SCHEMA_FIELDS,
    TELEMETRY_SERVICE_RE,
    TypedComponentType,
    _extract_ticket_fps,
    _split_clauses,
)
from backend.graph.graph_schema import EvidenceNode, GraphScope
from backend.graph.knowledge_graph_builder import EvaluationLabelStore, RuntimeKnowledgeGraph
from backend.rule_generation.sigma_compiler import SUPPORTED_OPERATOR_MAP
from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence
from backend.tickets.enrichment.behavioral_entity_linker import _scan_forbidden_keys_recursive

ATOMIC_PREDICATE_RE = re.compile(
    r"\b(?P<field>CommandLine|ParentImage|ParentCommandLine|Image|TargetFilename|TargetObject|"
    r"QueryName|GrantedAccess|DestinationIp|SourceIp|ScriptBlockText|EventID|SourceImage|TargetImage|Details)\b"
    r"(?:\s+(?P<op_word>contains|startswith|starts\s+with|endswith|ends\s+with|regex|equals)\s+"
    r"|\s*(?P<op_eq>=)\s*)"
    r"(?P<val>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s;,()]+)",
    re.IGNORECASE,
)

OP_STR_MAP: Dict[str, SelectionOperator] = {
    "contains": SelectionOperator.CONTAINS,
    "startswith": SelectionOperator.STARTSWITH,
    "starts with": SelectionOperator.STARTSWITH,
    "endswith": SelectionOperator.ENDSWITH,
    "ends with": SelectionOperator.ENDSWITH,
    "regex": SelectionOperator.REGEX,
    "equals": SelectionOperator.EQUALS,
    "=": SelectionOperator.EQUALS,
}


def _strip_outer_quotes(raw_val: str) -> Tuple[str, bool, bool]:
    """Return (value, is_quoted, is_malformed_quote)."""
    if not raw_val:
        return "", False, False
    if raw_val[0] in ('"', "'"):
        q = raw_val[0]
        if len(raw_val) >= 2 and raw_val[-1] == q:
            inner = raw_val[1:-1].replace(f"\\{q}", q).replace("\\\\", "\\")
            return inner, True, False
        return raw_val, True, True
    return raw_val, False, False


def _has_balanced_parens(expr: str) -> bool:
    depth = 0
    in_q: Optional[str] = None
    esc = False
    for ch in expr:
        if esc:
            esc = False
            continue
        if ch == "\\" and in_q is not None:
            esc = True
            continue
        if in_q is not None:
            if ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and in_q is None


def _parse_connector_between(between: str) -> Tuple[Optional[str], bool]:
    """Parse boolean connector between adjacent predicates without defaulting unknown connectors to AND."""
    stripped = between.strip()
    # Strip balanced outer parens around the connector boundary only
    stripped = re.sub(r"^[\s)]+", "", stripped)
    stripped = re.sub(r"[\s(]+$", "", stripped)
    norm = re.sub(r"\s+", " ", stripped.upper())
    if norm == "OR NOT":
        return "or not", True
    if norm == "AND NOT":
        return "and not", True
    if norm == "OR":
        return "or", True
    if norm == "AND":
        return "and", True
    return None, False


def _validate_condition_expression(condition: str, declared_ids: Set[str]) -> Tuple[bool, Optional[str]]:
    """Validate Sigma boolean condition expression against declared selection/filter IDs."""
    cond = (condition or "").strip()
    if not cond:
        return False, "EMPTY_CONDITION_EXPRESSION"
    if not _has_balanced_parens(cond):
        return False, "UNBALANCED_PARENTHESES_IN_CONDITION"
    tokens = re.findall(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*|[^\s()]+", cond)
    if not tokens:
        return False, "EMPTY_CONDITION_EXPRESSION"
    keywords = {"AND", "OR", "NOT"}
    expect_operand = True
    for tok in tokens:
        up = tok.upper()
        if tok == "(":
            if not expect_operand:
                return False, f"UNEXPECTED_OPEN_PAREN_IN_CONDITION"
        elif tok == ")":
            if expect_operand:
                return False, f"UNEXPECTED_CLOSE_PAREN_IN_CONDITION"
        elif up == "NOT":
            if not expect_operand:
                return False, "UNEXPECTED_NOT_IN_CONDITION"
        elif up in ("AND", "OR"):
            if expect_operand:
                return False, f"UNEXPECTED_OPERATOR_{up}_IN_CONDITION"
            expect_operand = True
        elif tok in declared_ids:
            if not expect_operand:
                return False, f"MISSING_BOOLEAN_OPERATOR_BEFORE_{tok}"
            expect_operand = False
        else:
            return False, f"UNDECLARED_OR_INVALID_CONDITION_IDENTIFIER:{tok}"
    if expect_operand:
        return False, "INCOMPLETE_TRAILING_CONDITION_EXPRESSION"
    return True, None


def _eval_boolean_condition(cond: str, env: Dict[str, bool]) -> Optional[bool]:
    """Evaluate a validated Sigma boolean condition (OR / AND / NOT / parens) under truth assignment env."""
    tokens = re.findall(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*", cond or "")
    pos = 0

    def parse_or() -> Optional[bool]:
        nonlocal pos
        val = parse_and()
        if val is None:
            return None
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            rhs = parse_and()
            if rhs is None:
                return None
            val = val or rhs
        return val

    def parse_and() -> Optional[bool]:
        nonlocal pos
        val = parse_not()
        if val is None:
            return None
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            rhs = parse_not()
            if rhs is None:
                return None
            val = val and rhs
        return val

    def parse_not() -> Optional[bool]:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].upper() == "NOT":
            pos += 1
            sub = parse_not()
            return (not sub) if sub is not None else None
        return parse_atom()

    def parse_atom() -> Optional[bool]:
        nonlocal pos
        if pos >= len(tokens):
            return None
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                return None
            pos += 1
            return val
        pos += 1
        return env.get(tok)

    res = parse_or()
    if pos != len(tokens):
        return None
    return res


def _are_conditions_equivalent(cond_a: str, cond_b: str, var_names: List[str]) -> bool:
    """Check Boolean semantic equivalence over <= 8 atomic predicate variables."""
    if not var_names:
        return False
    if len(var_names) > 8:
        return re.sub(r"\s+", " ", cond_a.strip().lower()) == re.sub(r"\s+", " ", cond_b.strip().lower())
    n = len(var_names)
    for mask in range(1 << n):
        env = {var_names[i]: bool((mask >> i) & 1) for i in range(n)}
        va = _eval_boolean_condition(cond_a, env)
        vb = _eval_boolean_condition(cond_b, env)
        if va is None or vb is None or va != vb:
            return False
    return True


class TypedPredicateGroundingServiceR1:
    """A5.4-R1 offline preflight, atomic typed grounding, and post-gen proposal verification."""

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
        for name, obj in [("ticket", ticket), ("fusion_result", fusion_result), ("a52_r2_result", a52_r2_result), ("runtime_graph", runtime_graph), ("evidence_catalog", evidence_catalog)]:
            if isinstance(obj, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore forbidden ({name}).")
        _scan_forbidden_keys_recursive(ticket if isinstance(ticket, dict) else (ticket.model_dump() if hasattr(ticket, "model_dump") else {}))
        _scan_forbidden_keys_recursive(fusion_result)

        tid, fps, _, _ = _extract_ticket_fps(ticket)
        if not tid:
            raise ValueError("MISSING_TICKET_ID")
        f_tid = (fusion_result.get("source_ticket_identity") or {}).get("ticket_id")
        if f_tid != tid:
            raise ValueError(f"TICKET_ID_MISMATCH: ticket={tid!r}, fusion={f_tid!r}")
        f_fps = fusion_result.get("source_text_fingerprints") or {}
        if not f_fps.get("title_sha256") or not f_fps.get("body_sha256"):
            raise ValueError("MISSING_FUSION_FINGERPRINTS")
        if f_fps["title_sha256"] != fps["title_sha256"] or f_fps["body_sha256"] != fps["body_sha256"]:
            raise ValueError("TICKET_FINGERPRINT_MISMATCH")

        # F04.3: Strict M2 no-KG isolation — never access runtime_graph in M2!
        effective_graph: Optional[RuntimeKnowledgeGraph] = runtime_graph if enable_graph_arm else None
        if not enable_graph_arm:
            kg_proj = str(fusion_result.get("kg_projection") or "disabled").lower()
            if kg_proj not in ("disabled", "none", ""):
                raise ValueError(f"NO_KG_ARM_CONTAMINATION: kg_projection={kg_proj!r}")
            for rec in fusion_result.get("selected_records") or []:
                if rec.get("origin") == "KG_ONLY" or rec.get("effective_graph_support"):
                    raise ValueError(f"NO_KG_ARM_CONTAMINATION: graph record '{rec.get('evidence_id')}' in M2.")

        rejected_seeds: Set[str] = set()
        eligible_starts: Set[str] = set()
        discovered_ids: Set[str] = set()
        traversed_edge_ids: Set[str] = set()
        if enable_graph_arm and a52_r2_result is not None:
            if a52_r2_result.get("source_ticket_id") != tid:
                raise ValueError(f"TICKET_ID_MISMATCH: A5.2-R2 source_ticket_id={a52_r2_result.get('source_ticket_id')!r}, ticket={tid!r}")
            r2_fps = a52_r2_result.get("source_text_fingerprints") or {}
            if r2_fps.get("title_sha256") != fps["title_sha256"] or r2_fps.get("body_sha256") != fps["body_sha256"]:
                raise ValueError("TICKET_FINGERPRINT_MISMATCH: A5.2-R2 mismatch.")
            if effective_graph is not None and isinstance(effective_graph.stats, dict) and effective_graph.stats.get("kg_projection"):
                if a52_r2_result.get("kg_projection") != effective_graph.stats["kg_projection"]:
                    raise ValueError("KG_PROJECTION_MISMATCH")
            discovered_ids = {str(x) for x in (a52_r2_result.get("discovered_evidence_ids") or []) if x}
            traversed_edge_ids = {str(te.get("edge_id")) for te in (a52_r2_result.get("traversed_edges") or []) if te.get("edge_id")}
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

        admitted_records: List[Dict[str, Any]] = []
        blocked_records: List[Dict[str, Any]] = []

        for rec in fusion_result.get("selected_records") or []:
            ev_id = str(rec.get("evidence_id") or "")
            # F04.2: Hydrate from canonical runtime-safe catalog when available
            cat_dict: Optional[Dict[str, Any]] = None
            if evidence_catalog and ev_id in evidence_catalog:
                raw_cat = evidence_catalog[ev_id]
                cat_dict = dict(raw_cat) if isinstance(raw_cat, dict) else raw_cat.model_dump()
                _scan_forbidden_keys_recursive(cat_dict)
                if is_prohibited_runtime_evidence(cat_dict, strict_role_and_provenance=False):
                    blocked_records.append({"evidence_id": ev_id, "reason": "PROHIBITED_RUNTIME_EVIDENCE"})
                    continue

            src = str(rec.get("source") or (cat_dict.get("source") if cat_dict else None) or "").strip()
            role = str(rec.get("evidence_role") or (cat_dict.get("evidence_role") if cat_dict else None) or "").strip().lower()
            src_rec_id = rec.get("source_record_id") or (cat_dict.get("source_record_id") if cat_dict else None)
            prov = rec.get("provenance") or (cat_dict.get("provenance") if cat_dict else None)

            if not role or role not in ALLOWED_EVIDENCE_ROLES:
                blocked_records.append({"evidence_id": ev_id, "reason": "UNKNOWN_OR_INVALID_EVIDENCE_ROLE"})
                continue
            if not src or (not src_rec_id and not prov):
                blocked_records.append({"evidence_id": ev_id, "reason": "MISSING_CANONICAL_PROVENANCE"})
                continue

            # Cross-check catalog vs record
            if cat_dict is not None:
                if rec.get("source") and cat_dict.get("source") and str(rec["source"]) != str(cat_dict["source"]):
                    blocked_records.append({"evidence_id": ev_id, "reason": "CONTRADICTORY_EVIDENCE_SOURCE"})
                    continue
                if rec.get("evidence_role") and cat_dict.get("evidence_role") and str(rec["evidence_role"]).lower() != str(cat_dict["evidence_role"]).lower():
                    blocked_records.append({"evidence_id": ev_id, "reason": "CONTRADICTORY_EVIDENCE_ROLE"})
                    continue
                if rec.get("raw_value") and cat_dict.get("raw_value") and str(rec["raw_value"]) != str(cat_dict["raw_value"]):
                    blocked_records.append({"evidence_id": ev_id, "reason": "CONTRADICTORY_EVIDENCE_CONTENT"})
                    continue

            # F04.1: Verify actual graph lineage when graph arm enabled
            verified_path: Optional[Dict[str, Any]] = None
            kg_lineage_ok = True
            kg_block_reason = None
            claims_graph = bool(enable_graph_arm and (rec.get("origin") == "KG_ONLY" or rec.get("effective_graph_support")))
            if claims_graph:
                if effective_graph is None or a52_r2_result is None:
                    kg_lineage_ok, kg_block_reason = False, "MISSING_RUNTIME_GRAPH_OR_LINEAGE"
                else:
                    ev_node = effective_graph.evidence_by_id.get(ev_id) or effective_graph.get_node(f"evidence:{ev_id}")
                    if not isinstance(ev_node, EvidenceNode):
                        kg_lineage_ok, kg_block_reason = False, "MISSING_GRAPH_EVIDENCE_NODE"
                    elif ev_node.source != src or ev_node.evidence_role.lower() != role:
                        kg_lineage_ok, kg_block_reason = False, "CONTRADICTORY_GRAPH_EVIDENCE_METADATA"
                    else:
                        paths = [p for p in (a52_r2_result.get("actual_evidence_paths") or []) if p.get("evidence_id") == ev_id]
                        if ev_id not in discovered_ids:
                            kg_lineage_ok, kg_block_reason = False, "NOT_IN_DISCOVERED_EVIDENCE_IDS"
                        elif not paths:
                            kg_lineage_ok, kg_block_reason = False, "MISSING_ACTUAL_PATH"
                        else:
                            p = paths[0]
                            l_status = p.get("lineage_status")
                            edge_ids = list(p.get("edge_ids") or [])
                            dirs = list(p.get("traversal_directions") or [])
                            rels = list(p.get("relation_types") or [])
                            p_rids = list(p.get("source_record_ids") or [])
                            p_rhashes = list(p.get("source_record_hashes") or [])
                            start_nid = p.get("originating_seed_id")
                            if not l_status or str(l_status).upper() not in {"VERIFIED", "VALID", "VERIFIED_ACTUAL_PATH", "VERIFIED_ACTUAL_TRAVERSAL"}:
                                kg_lineage_ok, kg_block_reason = False, f"MISSING_OR_INVALID_LINEAGE_STATUS:{l_status}"
                            elif start_nid not in eligible_starts or p.get("hop_count", len(edge_ids)) != len(edge_ids):
                                kg_lineage_ok, kg_block_reason = False, "REJECTED_OR_INVALID_SEED_OR_HOP"
                            elif len(edge_ids) == 0:
                                kg_lineage_ok, kg_block_reason = False, "ZERO_HOP_NOT_GRAPH_RELATIONAL"
                            elif any(eid not in traversed_edge_ids for eid in edge_ids):
                                kg_lineage_ok, kg_block_reason = False, "EDGE_NOT_IN_TRAVERSED_EDGES"
                            elif len(dirs) != len(edge_ids) or len(rels) != len(edge_ids) or len(p_rids) != len(edge_ids) or len(p_rhashes) != len(edge_ids):
                                kg_lineage_ok, kg_block_reason = False, "INCOMPLETE_PATH_METADATA"
                            elif any(not str(x or "").strip() for x in p_rids) or any(not str(x or "").strip() for x in p_rhashes):
                                kg_lineage_ok, kg_block_reason = False, "EMPTY_PROVENANCE_ID_OR_HASH"
                            else:
                                curr = start_nid
                                for idx, eid in enumerate(edge_ids):
                                    edge = effective_graph.edges.get(eid)
                                    if edge is None or edge.graph_scope == GraphScope.EVALUATION_ONLY or not edge.is_traversable:
                                        kg_lineage_ok, kg_block_reason = False, "INVALID_OR_PROHIBITED_EDGE"
                                        break
                                    if edge.relation_type.value != rels[idx]:
                                        kg_lineage_ok, kg_block_reason = False, "RELATION_MISMATCH"
                                        break
                                    if dirs[idx] == "FORWARD" and edge.source_id == curr:
                                        curr = edge.target_id
                                    elif dirs[idx] == "REVERSE" and edge.target_id == curr:
                                        curr = edge.source_id
                                    else:
                                        kg_lineage_ok, kg_block_reason = False, "CONNECTIVITY_OR_DIRECTION_MISMATCH"
                                        break
                                    if not edge.provenance or edge.provenance.source_record_id != p_rids[idx] or edge.provenance.source_record_hash != p_rhashes[idx]:
                                        kg_lineage_ok, kg_block_reason = False, "EDGE_PROVENANCE_MISMATCH"
                                        break
                                if kg_lineage_ok and curr != f"evidence:{ev_id}":
                                    kg_lineage_ok, kg_block_reason = False, "TERMINAL_EVIDENCE_MISMATCH"
                                if kg_lineage_ok:
                                    verified_path = p

            if rec.get("origin") == "KG_ONLY" and not kg_lineage_ok:
                blocked_records.append({"evidence_id": ev_id, "reason": kg_block_reason or "INVALID_KG_LINEAGE"})
                continue

            # Canonical text hydration (catalog first, then record; never from runtime_graph in M2!)
            if cat_dict is not None:
                ev_text = f"{cat_dict.get('raw_value', '')} {cat_dict.get('context', '')}".strip()
            elif enable_graph_arm and effective_graph is not None:
                enode = effective_graph.evidence_by_id.get(ev_id) or effective_graph.get_node(f"evidence:{ev_id}")
                ev_text = f"{enode.raw_value or ''} {enode.context or ''}".strip() if isinstance(enode, EvidenceNode) else str(rec.get("raw_value") or rec.get("context") or "")
            else:
                ev_text = str(rec.get("raw_value") or rec.get("context") or "")

            epistemic_map = {
                "reference_knowledge": "REFERENCE_GUIDANCE",
                "source_claim": "SOURCE_CLAIM",
                "derived": "DERIVED",
                "observation": "OBSERVED_INCIDENT",
            }
            admitted_records.append({
                **rec,
                "source": src,
                "source_record_id": src_rec_id,
                "evidence_role": role,
                "epistemic_status": epistemic_map[role],
                "verified_graph_support": bool(claims_graph and kg_lineage_ok and verified_path is not None),
                "verified_path": verified_path,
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
        tid, fps, inc_platform, inc_telemetry = _extract_ticket_fps(ticket)
        preflight = self.preflight_validate(
            ticket, fusion_result, a52_r2_result=a52_r2_result,
            runtime_graph=runtime_graph, evidence_catalog=evidence_catalog,
            enable_graph_arm=enable_graph_arm,
        )

        support_records: List[Dict[str, Any]] = []
        canonical_support_keys: Set[Tuple[str, str, str]] = set()
        unsupported_records: List[Dict[str, Any]] = list(preflight["blocked_records"])
        predicate_validations: List[Dict[str, Any]] = []
        narrative_items: List[Dict[str, Any]] = []
        kg_contributions: List[Dict[str, Any]] = []

        # F02: Incident observable grounding respecting role & A5.2-R2 conflict decisions
        obs_decisions = (a52_r2_result or {}).get("observable_decisions") or {}
        raw_obs = ticket.get("observables", []) if isinstance(ticket, dict) else (getattr(ticket, "observables", []) or [])
        for obs in raw_obs:
            is_d = isinstance(obs, dict)
            role_raw = (obs.get("role") if is_d else getattr(obs, "role", "INDICATOR")) or "INDICATOR"
            role_str = str(getattr(role_raw, "value", role_raw)).upper()
            val = str((obs.get("normalized_value") if is_d else getattr(obs, "normalized_value", None)) or (obs.get("raw_value") if is_d else getattr(obs, "raw_value", None)) or "").strip()
            if not val or role_str not in ("INDICATOR", "DERIVED_INDICATOR"):
                continue
            dec = obs_decisions.get(val.lower())
            if dec is not None and dec.get("eligible_as_seed") is False:
                unsupported_records.append({"component": val, "status": PredicateValidationStatus.CONTRADICTED.value, "reason": dec.get("reason", "CONFLICTED_OR_REJECTED_OBSERVABLE")})
                continue
            ep_mode = "OBSERVED_INCIDENT_VALUE" if role_str == "INDICATOR" else "DERIVED_INDICATOR_VALUE"
            canonical_support_keys.add((TypedComponentType.VALUE.value, val, ep_mode))
            support_records.append({
                "support_id": f"sup:obs:{hashlib.sha256(val.encode()).hexdigest()[:12]}",
                "component_type": TypedComponentType.VALUE.value,
                "canonical_value": val,
                "supporting_evidence_ids": [],
                "epistemic_mode": ep_mode,
                "grounding_status": PredicateValidationStatus.SUPPORTED.value if role_str == "INDICATOR" else PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value,
            })

        for rec in preflight["admitted_records"]:
            text = rec["canonical_text"]
            clauses = _split_clauses(text)
            role = rec["evidence_role"]
            is_incident_obs = (role == "observation")
            base_ok = PredicateValidationStatus.SUPPORTED if is_incident_obs else PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY

            # Logsource / telemetry compatibility check
            ev_logsource: Optional[str] = None
            ev_service: Optional[str] = None
            schema_status = base_ok
            schema_reason = "Source-backed schema."
            for cl in clauses:
                neg = bool(NEGATION_CLAUSE_RE.search(cl))
                ment = bool(DOC_OR_INSTALLED_MENTION_RE.search(cl))
                for m in LOGSOURCE_TOKEN_RE.findall(cl):
                    ls = m.lower()
                    if neg or ment:
                        unsupported_records.append({"evidence_id": rec["evidence_id"], "component": ls, "status": PredicateValidationStatus.CONTRADICTED.value if neg else PredicateValidationStatus.UNSUPPORTED.value})
                    else:
                        ev_logsource = ls
                        if inc_platform and inc_platform not in LOGSOURCE_PLATFORM_MAP.get(ls, set()):
                            schema_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA
                            schema_reason = f"Platform '{inc_platform}' incompatible with '{ls}'."
                        elif inc_telemetry and inc_telemetry.lower() != ls and ls not in inc_telemetry.lower():
                            schema_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA
                            schema_reason = f"Telemetry '{inc_telemetry}' incompatible with '{ls}'."
                        canonical_support_keys.add((TypedComponentType.LOGSOURCE.value, ls, schema_status.value))
                        support_records.append({
                            "support_id": f"sup:ls:{hashlib.sha256((ls + '|' + rec['evidence_id']).encode()).hexdigest()[:12]}",
                            "component_type": TypedComponentType.LOGSOURCE.value,
                            "canonical_value": ls,
                            "supporting_evidence_ids": [rec["evidence_id"]],
                            "epistemic_mode": rec["epistemic_status"],
                            "grounding_status": schema_status.value,
                            "validation_reason": schema_reason,
                        })
                for m in TELEMETRY_SERVICE_RE.findall(cl):
                    svc_norm = "sysmon" if "sysmon" in m.lower() else ("powershell" if ("powershell" in m.lower() or "scriptblock" in m.lower()) else m.lower())
                    if not neg and not ment:
                        ev_service = svc_norm
                        canonical_support_keys.add((TypedComponentType.TELEMETRY_SOURCE.value, svc_norm, base_ok.value))
                        support_records.append({
                            "support_id": f"sup:ts:{hashlib.sha256((svc_norm + '|' + rec['evidence_id']).encode()).hexdigest()[:12]}",
                            "component_type": TypedComponentType.TELEMETRY_SOURCE.value,
                            "canonical_value": svc_norm,
                            "supporting_evidence_ids": [rec["evidence_id"]],
                            "epistemic_mode": rec["epistemic_status"],
                            "grounding_status": base_ok.value,
                        })

            schema_key = ev_logsource or ev_service

            # ATT&CK techniques
            for cl in clauses:
                if not NEGATION_CLAUSE_RE.search(cl):
                    for tid_hit in sorted({m.upper() for m in ATTACK_ID_RE.findall(cl)}):
                        canonical_support_keys.add((TypedComponentType.ATTACK_TECHNIQUE.value, tid_hit, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value))
                        support_records.append({
                            "support_id": f"sup:atk:{hashlib.sha256((tid_hit + '|' + rec['evidence_id']).encode()).hexdigest()[:12]}",
                            "component_type": TypedComponentType.ATTACK_TECHNIQUE.value,
                            "canonical_value": tid_hit,
                            "supporting_evidence_ids": [rec["evidence_id"]],
                            "epistemic_mode": rec["epistemic_status"],
                            "grounding_status": PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value,
                        })

            # F01 + F02 + F03: Atomic Field-Operator-Value Tuple Binding in original source order
            atomic_predicates: List[Dict[str, Any]] = []
            condition_supported = True
            condition_error_reason: Optional[str] = None
            neg_guidance_re = re.compile(r"\b(?:no|never|without|unavailable|missing|disabled|do not|does not|don't|doesn't|not recommended|ruled out|false positive)\b|\b(?<!and\s)(?<!or\s)not\b", re.IGNORECASE)
            for cl in clauses:
                if neg_guidance_re.search(cl) or DOC_OR_INSTALLED_MENTION_RE.search(cl):
                    for nm in ATOMIC_PREDICATE_RE.finditer(cl):
                        nfld = nm.group("field")
                        nraw_op = re.sub(r"\s+", " ", (nm.group("op_word") or nm.group("op_eq") or "").strip().lower())
                        nsop = OP_STR_MAP.get(nraw_op)
                        nval, _, _ = _strip_outer_quotes(nm.group("val"))
                        unsupported_records.append({
                            "evidence_id": rec["evidence_id"],
                            "component": f"{nfld} {nsop.value if nsop else nraw_op} {nval}",
                            "field": nfld,
                            "operator": nsop.value if nsop else nraw_op,
                            "value": nval,
                            "status": PredicateValidationStatus.CONTRADICTED.value if neg_guidance_re.search(cl) else PredicateValidationStatus.UNSUPPORTED.value,
                            "reason": "NEGATED_OR_NON_DETECTION_GUIDANCE",
                        })
                    continue

                if not _has_balanced_parens(cl):
                    condition_supported = False
                    condition_error_reason = "UNBALANCED_PARENTHESES"
                    unsupported_records.append({
                        "evidence_id": rec["evidence_id"],
                        "component": cl,
                        "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                        "reason": "UNBALANCED_PARENTHESES",
                    })

                matches = list(ATOMIC_PREDICATE_RE.finditer(cl))
                # R1-F05.2: Do not flatten parenthesized Boolean grouping like (A OR B) AND C into A OR B AND C
                if len(matches) >= 2 and ("(" in cl or ")" in cl):
                    # Allow only if parens do not span across predicates (i.e. none between first match start and last match end)
                    inner_span = cl[matches[0].start():matches[-1].end()]
                    if "(" in inner_span or ")" in inner_span:
                        condition_supported = False
                        condition_error_reason = "UNSUPPORTED_BOOLEAN_GROUPING_PARENTHESES"
                        unsupported_records.append({
                            "evidence_id": rec["evidence_id"],
                            "component": cl,
                            "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                            "reason": condition_error_reason,
                        })
                for idx_m, m in enumerate(matches):
                    fld = m.group("field")
                    raw_op = (m.group("op_word") or m.group("op_eq") or "").strip().lower()
                    raw_op = re.sub(r"\s+", " ", raw_op)
                    sop = OP_STR_MAP.get(raw_op)
                    val, is_quoted, malformed_quote = _strip_outer_quotes(m.group("val"))

                    # Propagate F02 + C0-F03 schema, field, and quote compatibility status
                    if malformed_quote:
                        pred_status = PredicateValidationStatus.INCOMPLETE_SUPPORT
                        pred_reason = "MALFORMED_QUOTED_VALUE"
                    elif schema_status == PredicateValidationStatus.INCOMPATIBLE_SCHEMA:
                        pred_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA
                        pred_reason = schema_reason
                    elif not schema_key:
                        pred_status = PredicateValidationStatus.INCOMPLETE_SUPPORT
                        pred_reason = "UNKNOWN_SCHEMA"
                    elif fld not in SIGMA_SCHEMA_FIELDS.get(schema_key, set()):
                        pred_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA
                        pred_reason = f"Field '{fld}' incompatible with schema '{schema_key}'."
                    elif sop is None or sop not in SUPPORTED_OPERATOR_MAP:
                        pred_status = PredicateValidationStatus.UNSUPPORTED
                        pred_reason = f"Unsupported operator '{raw_op}'."
                    elif not val.strip():
                        pred_status = PredicateValidationStatus.INCOMPLETE_SUPPORT
                        pred_reason = "EMPTY_PREDICATE_VALUE"
                    else:
                        pred_status = base_ok
                        pred_reason = "Atomic tuple grounded."

                    connector_before = None
                    if idx_m > 0:
                        between = cl[matches[idx_m - 1].end():m.start()]
                        connector_before, conn_ok = _parse_connector_between(between)
                        if not conn_ok:
                            condition_supported = False
                            condition_error_reason = f"UNSUPPORTED_CONNECTOR:{between.strip()}"
                            unsupported_records.append({
                                "evidence_id": rec["evidence_id"],
                                "component": cl,
                                "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                                "reason": condition_error_reason,
                            })

                    sel_id = f"sel_{len(atomic_predicates)}"
                    atomic_predicates.append({
                        "selection_id": sel_id,
                        "evidence_id": rec["evidence_id"],
                        "logsource": schema_key,
                        "field": fld,
                        "operator": sop.value if sop else raw_op,
                        "value": val,
                        "is_quoted": is_quoted,
                        "malformed_quote": malformed_quote,
                        "connector_before": connector_before,
                        "epistemic_mode": rec["epistemic_status"],
                        "status": pred_status.value,
                        "reason": pred_reason,
                        "source_span": m.group(0),
                    })
                    if pred_status in (PredicateValidationStatus.SUPPORTED, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY):
                        canonical_support_keys.add((TypedComponentType.DETECTION_FIELD.value, f"{schema_key}:{fld}", pred_status.value))

            if atomic_predicates:
                if condition_supported:
                    cond_parts = []
                    for ap in atomic_predicates:
                        if ap["connector_before"]:
                            cond_parts.append(ap["connector_before"])
                        cond_parts.append(ap["selection_id"])
                    whole_cond: Optional[str] = " ".join(cond_parts)
                else:
                    whole_cond = None
                all_ok = condition_supported and all(ap["status"] in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value) for ap in atomic_predicates)
                whole_status = (
                    (PredicateValidationStatus.SUPPORTED.value if is_incident_obs else PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value)
                    if all_ok
                    else (
                        PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value
                        if any(ap["status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value for ap in atomic_predicates)
                        else PredicateValidationStatus.INCOMPLETE_SUPPORT.value
                    )
                )
                predicate_validations.append({
                    "evidence_id": rec["evidence_id"],
                    "atomic_predicates": atomic_predicates,
                    "condition": whole_cond,
                    "condition_supported": condition_supported,
                    "condition_error": condition_error_reason,
                    "source_expression": text,
                    "epistemic_mode": rec["epistemic_status"],
                    "status": whole_status,
                })
            else:
                # F05.1: Valid narrative reference knowledge remains eligible for pre-generation grounding bundle!
                narrative_items.append({
                    "evidence_id": rec["evidence_id"],
                    "source": rec["source"],
                    "source_record_id": rec["source_record_id"],
                    "epistemic_mode": rec["epistemic_status"],
                    "canonical_text": text,
                    "verified_graph_support": rec["verified_graph_support"],
                    "eligible_for_pregen_context": True,
                })

            if rec["verified_graph_support"]:
                pr = rec["verified_path"]
                edge_ids = list(pr.get("edge_ids") or [])
                hop_cnt = int(pr.get("hop_count") or len(edge_ids))
                if hop_cnt > 0 and len(edge_ids) == hop_cnt:
                    kg_contributions.append({
                        "evidence_id": rec["evidence_id"],
                        "origin": rec.get("origin"),
                        "originating_seed": pr.get("originating_seed_id"),
                        "actual_path": edge_ids,
                        "hop_count": hop_cnt,
                        "relation_types": pr.get("relation_types"),
                        "flat_independently_supplies": rec.get("origin") == "DUAL_ORIGIN",
                        "genuinely_additional": rec.get("origin") == "KG_ONLY",
                    })

        incident_verified_cnt = sum(1 for p in predicate_validations if p["status"] == PredicateValidationStatus.SUPPORTED.value)
        ref_only_cnt = sum(1 for p in predicate_validations if p["status"] == PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value)
        negated_preds = [u for u in unsupported_records if u.get("status") == PredicateValidationStatus.CONTRADICTED.value and u.get("field")]

        return {
            "contract_version": "a55_c0_v1",
            "ticket_id": tid,
            "ticket_fingerprints": fps,
            "enable_graph_arm": enable_graph_arm,
            "preflight": {"admitted_count": len(preflight["admitted_records"]), "blocked_records": preflight["blocked_records"]},
            "canonical_support_keys": sorted(canonical_support_keys),
            "typed_support_records": support_records,
            "predicate_validations": predicate_validations,
            "unsupported_and_abstention_records": unsupported_records,
            "kg_contributions": kg_contributions,
            "pre_generation_grounding_bundle": {
                "contract_version": "a55_c0_v1",
                "ticket_id": tid,
                "ticket_fingerprints": fps,
                "selected_evidence_ids": [r["evidence_id"] for r in preflight["admitted_records"]],
                "admitted_canonical_records": preflight["admitted_records"],
                "narrative_support_items": narrative_items,
                "typed_support_records": support_records,
                "verified_predicates": predicate_validations,
                "negated_predicates": negated_preds,
                "validated_graph_relationships": kg_contributions,
                "kg_contributions": kg_contributions,
                "incident_verified_predicates_count": incident_verified_cnt,
                "reference_only_predicates_count": ref_only_cnt,
                "eligible_for_llm_proposal": len(preflight["admitted_records"]) > 0,
                "serialized_to_llm": False,
                "cited_in_output": False,
                "verified_contribution": False,
            },
        }

    def verify_proposed_detection_spec(
        self,
        ticket: Any,
        grounding_result: Dict[str, Any],
        proposed_spec: Any,
        *,
        require_incident_applicability: bool = False,
    ) -> Dict[str, Any]:
        """C0-F01 + C0-F02: Strict offline post-generation atomic-predicate verification."""
        tid, fps, inc_platform, inc_telemetry = _extract_ticket_fps(ticket)
        bundle = (grounding_result or {}).get("pre_generation_grounding_bundle")
        if not isinstance(bundle, dict):
            return {
                "contract_version": "a55_c0_v1",
                "accepted": False,
                "verified": False,
                "status": PredicateValidationStatus.UNSUPPORTED.value,
                "violations": [{"code": "MISSING_GROUNDING_BUNDLE", "reason": "Missing pre_generation_grounding_bundle."}],
                "verified_selections": [],
                "selection_results": [],
                "incident_applicable": False,
            }

        # C0-F01.5 + C0-F02: Verify ticket identity and fingerprints across ticket, grounding_result, and bundle
        g_tid = grounding_result.get("ticket_id")
        b_tid = bundle.get("ticket_id", g_tid)
        g_fps = grounding_result.get("ticket_fingerprints") or {}
        b_fps = bundle.get("ticket_fingerprints") or g_fps
        if not tid or g_tid != tid or b_tid != tid:
            return {
                "contract_version": "a55_c0_v1",
                "accepted": False,
                "verified": False,
                "status": PredicateValidationStatus.UNSUPPORTED.value,
                "violations": [{"code": "TICKET_ID_MISMATCH", "reason": f"Ticket '{tid}' does not match grounding '{g_tid}'/'{b_tid}'."}],
                "verified_selections": [],
                "selection_results": [],
                "incident_applicable": False,
            }
        if (
            g_fps.get("title_sha256") != fps.get("title_sha256")
            or g_fps.get("body_sha256") != fps.get("body_sha256")
            or b_fps.get("title_sha256") != fps.get("title_sha256")
            or b_fps.get("body_sha256") != fps.get("body_sha256")
        ):
            return {
                "contract_version": "a55_c0_v1",
                "accepted": False,
                "verified": False,
                "status": PredicateValidationStatus.UNSUPPORTED.value,
                "violations": [{"code": "TICKET_FINGERPRINT_MISMATCH", "reason": "Ticket fingerprints do not match grounding bundle."}],
                "verified_selections": [],
                "selection_results": [],
                "incident_applicable": False,
            }

        # Coerce DetectionSpecification Pydantic model or dict
        spec_dict = proposed_spec.model_dump() if hasattr(proposed_spec, "model_dump") else dict(proposed_spec or {})
        if spec_dict.get("ticket_id") and str(spec_dict["ticket_id"]) != tid:
            return {
                "contract_version": "a55_c0_v1",
                "accepted": False,
                "verified": False,
                "status": PredicateValidationStatus.UNSUPPORTED.value,
                "violations": [{"code": "SPEC_TICKET_ID_MISMATCH", "reason": f"Proposed spec ticket_id '{spec_dict.get('ticket_id')}' != '{tid}'."}],
                "verified_selections": [],
                "selection_results": [],
                "incident_applicable": False,
            }

        admitted_by_id = {r["evidence_id"]: r for r in (bundle.get("admitted_canonical_records") or [])}
        pred_vals = bundle.get("verified_predicates") or grounding_result.get("predicate_validations") or []
        atomic_by_ev: Dict[str, List[Dict[str, Any]]] = {}
        for pv in pred_vals:
            ev_id = str(pv.get("evidence_id") or "")
            atomic_by_ev.setdefault(ev_id, []).extend(pv.get("atomic_predicates") or [])
        negated_preds = bundle.get("negated_predicates") or [
            u for u in (grounding_result.get("unsupported_and_abstention_records") or [])
            if u.get("status") == PredicateValidationStatus.CONTRADICTED.value and u.get("field")
        ]

        ls_dict = spec_dict.get("logsource") or spec_dict.get("log_source") or {}
        if hasattr(ls_dict, "model_dump"):
            ls_dict = ls_dict.model_dump()
        schema_key = str(ls_dict.get("category") or ls_dict.get("service") or "").strip().lower()
        violations: List[Dict[str, Any]] = []
        if schema_key and inc_platform and inc_platform not in LOGSOURCE_PLATFORM_MAP.get(schema_key, set()):
            violations.append({"code": "INCOMPATIBLE_SCHEMA", "reason": f"Platform '{inc_platform}' incompatible with '{schema_key}'."})
            return {
                "contract_version": "a55_c0_v1",
                "accepted": False,
                "verified": False,
                "status": PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value,
                "reason": violations[0]["reason"],
                "violations": violations,
                "verified_selections": [],
                "selection_results": [],
                "incident_applicable": False,
            }
        if schema_key and inc_telemetry and inc_telemetry.lower() != schema_key and schema_key not in inc_telemetry.lower():
            violations.append({"code": "INCOMPATIBLE_SCHEMA", "reason": f"Telemetry '{inc_telemetry}' incompatible with '{schema_key}'."})
            return {
                "contract_version": "a55_c0_v1",
                "accepted": False,
                "verified": False,
                "status": PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value,
                "reason": violations[0]["reason"],
                "violations": violations,
                "verified_selections": [],
                "selection_results": [],
                "incident_applicable": False,
            }

        raw_selections = spec_dict.get("selection_conditions")
        if raw_selections is None:
            raw_selections = spec_dict.get("selections") or []
        raw_filters = spec_dict.get("filters") or []

        pv_by_ev: Dict[str, Dict[str, Any]] = {
            str(pv.get("evidence_id") or ""): pv for pv in pred_vals
        }

        sel_results: List[Dict[str, Any]] = []
        filter_results: List[Dict[str, Any]] = []
        verified_selections: List[Dict[str, Any]] = []
        seen_sel_ids: Set[str] = set()
        declared_ids: Set[str] = set()
        prop_to_src_sid: Dict[str, Tuple[str, str]] = {}

        # C1.2: Verify every filter against source-backed support (never skip filters!)
        for flt in raw_filters:
            fd = flt.model_dump() if hasattr(flt, "model_dump") else dict(flt or {})
            fid = str(fd.get("filter_id") or "").strip()
            ffld = str(fd.get("field") or "").strip()
            fraw_op = fd.get("operator")
            fop = str(getattr(fraw_op, "value", fraw_op) or "").strip().lower()
            fraw_val = fd.get("value")
            fev_ids = list(fd.get("evidence_ids") or [])

            if not fid:
                violations.append({"code": "MISSING_FILTER_ID", "reason": "Filter missing filter_id."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "MISSING_FILTER_ID"})
                continue
            if fid in declared_ids:
                violations.append({"code": "DUPLICATE_FILTER_ID", "selection_id": fid, "reason": f"Duplicate filter_id '{fid}'."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "DUPLICATE_FILTER_ID"})
                continue
            declared_ids.add(fid)

            if fraw_val is None or (isinstance(fraw_val, str) and not fraw_val.strip()) or (isinstance(fraw_val, list) and len(fraw_val) == 0):
                violations.append({"code": "UNSUPPORTED_FILTER", "selection_id": fid, "reason": f"Filter '{fid}' has empty or missing value."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value, "reason": "EMPTY_OR_MALFORMED_VALUE"})
                continue
            fval_str = str(fraw_val).strip() if not isinstance(fraw_val, list) else ",".join(str(x).strip() for x in fraw_val)
            if not fev_ids or any(eid not in admitted_by_id for eid in fev_ids):
                violations.append({"code": "UNSUPPORTED_FILTER", "selection_id": fid, "reason": f"Filter '{fid}' cited evidence missing or not admitted."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "CITED_EVIDENCE_NOT_ADMITTED"})
                continue
            if not schema_key or ffld not in SIGMA_SCHEMA_FIELDS.get(schema_key, set()):
                violations.append({"code": "UNSUPPORTED_FILTER", "selection_id": fid, "reason": f"Filter '{fid}' field '{ffld}' incompatible with '{schema_key}'."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value, "reason": "INCOMPATIBLE_SCHEMA"})
                continue
            if fop not in {o.value for o in SUPPORTED_OPERATOR_MAP}:
                violations.append({"code": "UNSUPPORTED_FILTER", "selection_id": fid, "reason": f"Filter '{fid}' unsupported operator '{fop}'."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "UNSUPPORTED_OPERATOR"})
                continue

            # Filter must be supported by an atomic predicate or negated exclusion in cited evidence
            matched_flt = None
            for eid in fev_ids:
                for ap in atomic_by_ev.get(eid, []):
                    if (
                        str(ap.get("field") or "").lower() == ffld.lower()
                        and str(ap.get("operator") or "").lower() == fop
                        and str(ap.get("value") or "").strip().lower() == fval_str.lower()
                        and ap.get("status") in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value)
                    ):
                        matched_flt = ap
                        break
                if matched_flt is not None:
                    break
            if matched_flt is None:
                matched_flt = next(
                    (
                        np for np in negated_preds
                        if str(np.get("evidence_id") or "") in fev_ids
                        and str(np.get("field") or "").lower() == ffld.lower()
                        and str(np.get("operator") or "").lower() == fop
                        and str(np.get("value") or "").strip().lower() == fval_str.lower()
                    ),
                    None,
                )
            if matched_flt is None:
                violations.append({"code": "UNSUPPORTED_FILTER", "selection_id": fid, "reason": f"Filter '{fid}' has no source-backed support in cited evidence."})
                filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "UNGROUNDED_PROPOSED_FILTER_IN_CITED_EVIDENCE"})
                continue
            filter_results.append({"filter_id": fid, "status": PredicateValidationStatus.SUPPORTED.value, "reason": "Verified filter."})

        for sel in raw_selections:
            sd = sel.model_dump() if hasattr(sel, "model_dump") else dict(sel or {})
            sid = str(sd.get("selection_id") or "").strip()
            fld = str(sd.get("field") or "").strip()
            raw_op = sd.get("operator")
            op = str(getattr(raw_op, "value", raw_op) or "").strip().lower()
            raw_val = sd.get("value")
            ev_ids = list(sd.get("evidence_ids") or [])

            if not sid:
                violations.append({"code": "MISSING_SELECTION_ID", "reason": "Selection missing selection_id."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "MISSING_SELECTION_ID"})
                continue
            if sid in seen_sel_ids or sid in declared_ids:
                violations.append({"code": "DUPLICATE_SELECTION_ID", "selection_id": sid, "reason": f"Duplicate selection_id '{sid}'."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "DUPLICATE_SELECTION_ID"})
                continue
            seen_sel_ids.add(sid)
            declared_ids.add(sid)

            # Empty / malformed value check
            if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()) or (isinstance(raw_val, list) and len(raw_val) == 0):
                violations.append({"code": "EMPTY_OR_MALFORMED_VALUE", "selection_id": sid, "reason": f"Selection '{sid}' has empty or missing value."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value, "reason": "EMPTY_OR_MALFORMED_VALUE"})
                continue
            val_str = str(raw_val).strip() if not isinstance(raw_val, list) else ",".join(str(x).strip() for x in raw_val)
            if isinstance(raw_val, str) and len(raw_val) >= 1 and raw_val[0] in ('"', "'") and (len(raw_val) < 2 or raw_val[-1] != raw_val[0]):
                violations.append({"code": "MALFORMED_QUOTED_VALUE", "selection_id": sid, "reason": f"Selection '{sid}' has unclosed quoted value."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value, "reason": "MALFORMED_QUOTED_VALUE"})
                continue

            if not ev_ids or any(eid not in admitted_by_id for eid in ev_ids):
                violations.append({"code": "CITED_EVIDENCE_NOT_ADMITTED", "selection_id": sid, "reason": "Cited evidence missing or not admitted."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "CITED_EVIDENCE_NOT_ADMITTED"})
                continue
            if not schema_key or fld not in SIGMA_SCHEMA_FIELDS.get(schema_key, set()):
                violations.append({"code": "INCOMPATIBLE_SCHEMA", "selection_id": sid, "reason": f"Field '{fld}' incompatible with '{schema_key}'."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value, "reason": f"Field '{fld}' incompatible with '{schema_key}'."})
                continue
            if op not in {o.value for o in SUPPORTED_OPERATOR_MAP}:
                violations.append({"code": "UNSUPPORTED_OPERATOR", "selection_id": sid, "reason": f"Unsupported operator '{op}'."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": f"Unsupported operator '{op}'."})
                continue

            # Check negated-evidence contradiction first
            contradicted = any(
                str(np.get("evidence_id") or "") in ev_ids
                and str(np.get("field") or "").lower() == fld.lower()
                and str(np.get("operator") or "").lower() == op
                and str(np.get("value") or "").strip().lower() == val_str.lower()
                for np in negated_preds
            )
            if contradicted:
                violations.append({"code": "NEGATED_EVIDENCE_CONTRADICTION", "selection_id": sid, "reason": f"Selection '{sid}' contradicts negated evidence."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.CONTRADICTED.value, "reason": "NEGATED_EVIDENCE_CONTRADICTION"})
                continue

            # Atomic predicate entailment (no independent substring concatenation, no operator substitution!)
            # A1.2: Preserve typed value semantics and case-sensitivity for equals / regex
            matched_atomic = None
            matched_eid = None
            for eid in ev_ids:
                for ap in atomic_by_ev.get(eid, []):
                    ap_fld = str(ap.get("field") or "")
                    ap_op = str(ap.get("operator") or "").lower()
                    ap_val = ap.get("value")
                    if ap_fld.lower() != fld.lower() or ap_op != op:
                        continue
                    if ap.get("status") not in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value):
                        continue
                    if op in ("equals", "regex"):
                        val_ok = (type(ap_val) is type(raw_val) and ap_val == raw_val) or (isinstance(ap_val, str) and isinstance(raw_val, str) and ap_val.strip() == val_str)
                    else:
                        val_ok = str(ap_val or "").strip().lower() == val_str.lower()
                    if val_ok:
                        matched_atomic = ap
                        matched_eid = eid
                        break
                if matched_atomic is not None:
                    break

            if matched_atomic is None:
                violations.append({"code": "NO_ATOMIC_PREDICATE_SUPPORT", "selection_id": sid, "reason": f"No atomic '{fld} {op} {val_str}' predicate in cited evidence."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.UNSUPPORTED.value, "reason": "UNGROUNDED_PROPOSED_PREDICATE_IN_CITED_EVIDENCE"})
                continue

            # C1.2: Check actual source schema compatibility (e.g. process_creation vs sysmon)
            ap_logsource = str(matched_atomic.get("logsource") or "").strip().lower()
            if ap_logsource and ap_logsource != schema_key:
                violations.append({"code": "SOURCE_SCHEMA_MISMATCH", "selection_id": sid, "reason": f"Source schema '{ap_logsource}' does not match proposed '{schema_key}' without an established mapping."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value, "reason": "SOURCE_SCHEMA_MISMATCH"})
                continue

            # C1.2: Do not allow atomic predicate from an incomplete source expression to establish whole-rule correctness
            parent_pv = pv_by_ev.get(matched_eid or "")
            if parent_pv is not None and parent_pv.get("condition_supported") is False:
                violations.append({"code": "INCOMPLETE_SOURCE_CONDITION", "selection_id": sid, "reason": parent_pv.get("condition_error") or "Source condition is incomplete or unsupported."})
                sel_results.append({"selection_id": sid, "status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value, "reason": "INCOMPLETE_SOURCE_CONDITION"})
                continue

            prop_to_src_sid[sid] = (matched_eid or "", str(matched_atomic.get("selection_id") or ""))
            ap_status = matched_atomic["status"]
            entry = {
                "selection_id": sid,
                "status": ap_status,
                "incident_applicable": ap_status == PredicateValidationStatus.SUPPORTED.value,
                "reason": "Verified against atomic source predicate and Sigma schema.",
            }
            sel_results.append(entry)
            verified_selections.append(entry)

        # Validate condition expression syntax + A1.2 whole-condition semantic verification
        cond_str = spec_dict.get("condition")
        cond_valid = True
        cond_err: Optional[str] = None
        condition_incomplete = False
        if cond_str is not None:
            cond_valid, cond_err = _validate_condition_expression(str(cond_str), declared_ids)
            if not cond_valid:
                violations.append({"code": "INVALID_CONDITION_EXPRESSION", "reason": cond_err or "Invalid condition."})
            elif len(violations) == 0 and prop_to_src_sid:
                cited_pvs = {eid for (eid, _) in prop_to_src_sid.values() if eid in pv_by_ev}
                if len(cited_pvs) == 1 and not raw_filters:
                    only_eid = next(iter(cited_pvs))
                    pv = pv_by_ev[only_eid]
                    src_cond = pv.get("condition")
                    if src_cond and pv.get("condition_supported", True):
                        # Single-pass replacement so swapped IDs (sel_0<->sel_1) never collide
                        sid_map = {p_sid: s_sid for p_sid, (_, s_sid) in prop_to_src_sid.items()}
                        pat = re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(sid_map, key=len, reverse=True)) + r")\b")
                        mapped_cond = pat.sub(lambda m: sid_map[m.group(0)], str(cond_str))
                        src_vars = [ap["selection_id"] for ap in (pv.get("atomic_predicates") or [])]
                        if not _are_conditions_equivalent(mapped_cond, src_cond, src_vars):
                            cond_valid = False
                            cond_err = f"CONDITION_SEMANTIC_MISMATCH: proposed '{cond_str}' is not equivalent to source '{src_cond}'."
                            violations.append({"code": "CONDITION_SEMANTIC_MISMATCH", "reason": cond_err})
                    else:
                        condition_incomplete = True
                        cond_err = "SOURCE_CONDITION_INCOMPLETE_OR_UNSUPPORTED"
                        violations.append({"code": "INCOMPLETE_SOURCE_CONDITION", "reason": cond_err})
                else:
                    # A1.2: Multi-source Boolean conditions or conditions with filters cannot be silently promoted to SUPPORTED
                    condition_incomplete = True
                    cond_err = "UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION"
                    violations.append({"code": "UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION", "reason": cond_err})
        elif len(raw_selections) > 1:
            cond_valid = False
            cond_err = "MISSING_CONDITION_FOR_MULTIPLE_SELECTIONS"
            violations.append({"code": "MISSING_CONDITION_EXPRESSION", "reason": cond_err})

        if not sel_results:
            violations.append({"code": "NO_SELECTIONS", "reason": "Proposed specification contains no selections."})

        all_incident_supported = bool(sel_results) and all(r["status"] == PredicateValidationStatus.SUPPORTED.value for r in sel_results)
        all_ref_or_supported = bool(sel_results) and all(r["status"] in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value) for r in sel_results)
        incident_applicable = (len(violations) == 0) and cond_valid and not condition_incomplete and all_incident_supported
        accepted = incident_applicable if require_incident_applicability else ((len(violations) == 0) and cond_valid and not condition_incomplete and all_ref_or_supported)

        if incident_applicable:
            overall_status = PredicateValidationStatus.SUPPORTED.value
        elif len(violations) == 0 and cond_valid and not condition_incomplete and all_ref_or_supported:
            overall_status = PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value
        elif condition_incomplete:
            overall_status = PredicateValidationStatus.INCOMPLETE_SUPPORT.value
        elif any(r["status"] == PredicateValidationStatus.CONTRADICTED.value for r in sel_results):
            overall_status = PredicateValidationStatus.CONTRADICTED.value
        elif any(r["status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value for r in sel_results + filter_results):
            overall_status = PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value
        elif any(r["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value for r in sel_results + filter_results):
            overall_status = PredicateValidationStatus.INCOMPLETE_SUPPORT.value
        else:
            overall_status = PredicateValidationStatus.UNSUPPORTED.value

        return {
            "contract_version": "a55_c0_v1",
            "accepted": accepted,
            "verified": accepted,
            "status": overall_status,
            "violations": violations,
            "verified_selections": verified_selections,
            "selection_results": sel_results,
            "filter_results": filter_results,
            "condition_validation": {"valid": cond_valid, "error": cond_err},
            "incident_applicable": incident_applicable,
        }
