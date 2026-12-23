"""Gate 3 V3: Final Structured Decision Contract Runner for PUB05 (M2 vs M3).

Separates semantic LLM decisions (predicate_groups DNF over compact aliases)
from mechanical serialization and provenance reconstruction.
Preserves V1 and V2 artifacts untouched. Defaults to --mode dry-run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, ConfigDict, Field

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    BehavioralHypothesisCandidate,
    build_gsel_v2_behavioral_bundle,
    count_unique_normalized_predicates,
    materialize_gsel_v2_candidates,
)
from backend.detection_spec.typed_predicate_grounding_c0_v2 import verify_gsel_v2_spec_with_c0_v2
from backend.rule_evaluation.app44d_metrics_adapter import aggregate_replay_traces
from backend.rule_execution.app44d_pipeline import replay_events
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.tickets.enrichment.st2_v2 import enrich_st2_v2
from backend.tickets.st1_v2 import ingest_st1_v2

ROOT = Path(r"c:\CT502H\thesis-cti")
CASE_ID = "pub_05_splunk_schtasks"
CASES_DIR = ROOT / "datasets/sigmagen_sied_v1/cases"
BAL_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval"
KG_DIR = ROOT / "outputs/kg_v2_runtime"
GATE2_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case"
CAT_PATH = GATE2_DIR / "shared_detection_catalog_v2_gate2.json"
OUT_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live_v3"

RUNTIME_CONFIG: Dict[str, Any] = {
    "provider": "ollama_local",
    "endpoint": "http://127.0.0.1:11434/api/chat",
    "tags_endpoint": "http://127.0.0.1:11434/api/tags",
    "model": "gpt-oss:20b",
    "pinned_model_digest": "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe",
    "quantization": "MXFP4",
    "num_gpu": 0,
    "num_ctx": 16384,
    "num_predict": 8192,
    "http_timeout_seconds": 1800.0,
    "max_planned_requests": 2,
    "retries": 0,
    "fallback": False,
    "automatic_repair": False,
}

SYSTEM_PROMPT = (
    "You are a grounded Sigma detection engineering assistant. "
    "Return a single JSON object containing ALL 10 required fields: "
    "incident_analysis_summary, detection_objective, predicate_groups, "
    "reference_knowledge_utilization, graph_evidence_used, graph_evidence_aliases, "
    "graph_evidence_utilization, rationale, limitations_or_abstention, and abstain.\n"
    "Contract:\n"
    "1) predicate_groups is bounded DNF over prompt-local candidate aliases (AND within each inner group, OR between groups). "
    "Generic example: [[\"C01\", \"C02\"]] means (C01 AND C02); [[\"C01\", \"C02\"], [\"C03\", \"C04\"]] means (C01 AND C02) OR (C03 AND C04).\n"
    "2) Do NOT write raw hash IDs or Boolean strings; use ONLY the exact Cxx aliases from candidate_registry.\n"
    "3) If abstain is false: predicate_groups must have >=1 non-empty group. If abstain is true: predicate_groups must be [].\n"
    "4) detection_objective must describe the operational detection behavior and relevant telemetry fields/indicators, not solely an ATT&CK technique name.\n"
    "5) graph_evidence_used & graph_evidence_aliases: set graph_evidence_used=true and cite Gxx aliases ONLY if graph_evidence is present and used; otherwise set graph_evidence_used=false, graph_evidence_aliases=[].\n"
    "6) rationale & limitations_or_abstention: concise, evidence-based, honest; do NOT claim rule validity or detection effectiveness is guaranteed."
)


class Gate3V3LLMDecision(BaseModel):
    """Strict 10-field structured decision schema with zero defaults."""
    model_config = ConfigDict(extra="forbid")

    incident_analysis_summary: str = Field(..., min_length=1)
    detection_objective: str = Field(..., min_length=1)
    predicate_groups: List[List[str]] = Field(...)
    reference_knowledge_utilization: str = Field(..., min_length=1)
    graph_evidence_used: bool = Field(...)
    graph_evidence_aliases: List[str] = Field(...)
    graph_evidence_utilization: str = Field(..., min_length=1)
    rationale: str = Field(..., min_length=1)
    limitations_or_abstention: str = Field(..., min_length=1)
    abstain: bool = Field(...)


REQUIRED_V3_FIELDS: Tuple[str, ...] = tuple(Gate3V3LLMDecision.model_fields.keys())


def build_gate3_v3_response_schema(candidate_aliases: List[str], graph_aliases: List[str]) -> Dict[str, Any]:
    """Build JSON schema with enum constraints on candidate and graph aliases."""
    schema = Gate3V3LLMDecision.model_json_schema()
    if candidate_aliases:
        schema["properties"]["predicate_groups"]["items"] = {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "enum": candidate_aliases},
        }
    if graph_aliases:
        schema["properties"]["graph_evidence_aliases"]["items"] = {"type": "string", "enum": graph_aliases}
    else:
        schema["properties"]["graph_evidence_aliases"]["maxItems"] = 0
    return schema


class _EvalEvent:
    def __init__(self, event_id: str, label: str, case_id: str, fields: Dict[str, Any]):
        self.benchmark_event_id = event_id
        self.ground_truth_label = label
        self.target_case_ids = [case_id]
        self.normalized_fields = fields


def _logsource_getter(ev: _EvalEvent) -> Dict[str, Any]:
    return {"category": ev.normalized_fields.get("logsource_category", "unknown"), "product": ev.normalized_fields.get("platform", "windows")}


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha256_file(p: Path) -> str:
    return _sha256_bytes(p.read_bytes())


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _estimate_tokens(text: str) -> Dict[str, Any]:
    try:
        import tiktoken
        enc = tiktoken.get_encoding("cl100k_base")
        return {
            "tokenizer": "tiktoken:cl100k_base (proxy_for_gpt_oss_20b)",
            "uncertainty_note": "Proxy BPE tokenizer; +/-15% safety margin enforced at runtime.",
            "tokens": len(enc.encode(text)),
        }
    except Exception:
        return {
            "tokenizer": "char_div_4_approx",
            "uncertainty_note": "Character heuristic; +/-15% safety margin enforced at runtime.",
            "tokens": max(1, len(text) // 4),
        }


def enforce_context_budget(system_prompt: str, user_prompt: str, schema_dict: Dict[str, Any], *, num_ctx: int, num_predict: int) -> Dict[str, Any]:
    sys_tok = _estimate_tokens(system_prompt)
    usr_tok = _estimate_tokens(user_prompt)
    schema_tok = _estimate_tokens(json.dumps(schema_dict))
    raw_in = sys_tok["tokens"] + usr_tok["tokens"] + schema_tok["tokens"] + 128
    buffered_in = int(raw_in * 1.15)
    budget_safe = (buffered_in + num_predict) <= num_ctx
    info = {
        "tokenizer": usr_tok["tokenizer"],
        "uncertainty_note": usr_tok["uncertainty_note"],
        "system_tokens": sys_tok["tokens"],
        "user_tokens": usr_tok["tokens"],
        "schema_and_message_overhead_tokens": schema_tok["tokens"] + 128,
        "raw_estimated_input_tokens": raw_in,
        "buffered_input_tokens_1_15x": buffered_in,
        "num_ctx": num_ctx,
        "num_predict": num_predict,
        "remaining_for_generation_buffered": num_ctx - buffered_in,
        "budget_safe": budget_safe,
    }
    if not budget_safe:
        raise RuntimeError(f"Context budget exceeded: buffered_in={buffered_in} + num_predict={num_predict} > num_ctx={num_ctx}")
    return info


def extract_supporting_span(canonical_text: str, terms: List[str], *, max_chars: int = 260) -> str:
    txt = str(canonical_text or "")
    if len(txt) <= max_chars:
        return txt
    low = txt.lower()
    hit_pos = None
    for t in terms:
        t_clean = str(t or "").lstrip("\\/").lower().strip()
        if t_clean:
            pos = low.find(t_clean)
            if pos >= 0:
                hit_pos = pos
                break
    if hit_pos is None:
        return txt[:max_chars] + "..."
    start = max(0, hit_pos - 120)
    end = min(len(txt), start + max_chars)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(txt) else ""
    return prefix + txt[start:end] + suffix


def build_alias_maps(gb: Any, gpaths: List[Dict[str, Any]], fus: Dict[str, Any]) -> Dict[str, Any]:
    """Build deterministic immutable alias maps for candidates (Cxx) and graph evidence (Gxx)."""
    cands_sorted = sorted(gb.behavioral_hypotheses, key=lambda h: (h.observed_source_ref, h.field, h.operator, h.value, h.candidate_id))
    cand_alias_to_id: Dict[str, str] = {}
    cand_id_to_alias: Dict[str, str] = {}
    for i, h in enumerate(cands_sorted, start=1):
        alias = f"C{i:02d}"
        cand_alias_to_id[alias] = h.candidate_id
        cand_id_to_alias[h.candidate_id] = alias

    graph_refs = [r for r in fus["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED"]
    graph_alias_to_item: Dict[str, Dict[str, Any]] = {}
    for i, r in enumerate(graph_refs, start=1):
        alias = f"G{i:02d}"
        graph_alias_to_item[alias] = {"evidence_id": r["evidence_id"], "record_kind": r["record_kind"]}

    return {
        "candidate_alias_to_id": cand_alias_to_id,
        "candidate_id_to_alias": cand_id_to_alias,
        "graph_alias_to_item": graph_alias_to_item,
    }


def validate_and_resolve_v3_decision(
    *,
    content_str: str,
    alias_maps: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate 10-field V3 JSON, alias membership, DNF structure, and graph citations without auto-repair."""
    try:
        raw_obj = json.loads(content_str)
    except Exception as exc:
        return {"ok": False, "failure_category": "INVALID_JSON", "errors": [str(exc)], "parsed": None}

    if not isinstance(raw_obj, dict):
        return {"ok": False, "failure_category": "SCHEMA_VALIDATION_FAILED", "errors": ["Top-level JSON must be an object."], "parsed": None}

    missing = [k for k in REQUIRED_V3_FIELDS if k not in raw_obj]
    if missing:
        return {"ok": False, "failure_category": "MISSING_REQUIRED_FIELDS", "errors": [f"Missing required fields: {missing}"], "missing_fields": missing, "parsed": None}

    try:
        parsed = Gate3V3LLMDecision.model_validate(raw_obj)
    except Exception as exc:
        return {"ok": False, "failure_category": "SCHEMA_VALIDATION_FAILED", "errors": [str(exc)], "parsed": None}

    cand_map: Dict[str, str] = alias_maps["candidate_alias_to_id"]
    graph_map: Dict[str, Dict[str, Any]] = alias_maps["graph_alias_to_item"]

    # Graph citation validation
    if parsed.graph_evidence_used:
        if not parsed.graph_evidence_aliases:
            return {"ok": False, "failure_category": "INVALID_GRAPH_CITATIONS", "errors": ["graph_evidence_used=True requires non-empty graph_evidence_aliases."], "parsed": parsed}
        bad_g = sorted(set(parsed.graph_evidence_aliases) - set(graph_map.keys()))
        if bad_g:
            return {"ok": False, "failure_category": "INVALID_GRAPH_CITATIONS", "errors": [f"Unknown graph aliases: {bad_g}"], "parsed": parsed}
    else:
        if parsed.graph_evidence_aliases:
            return {"ok": False, "failure_category": "INVALID_GRAPH_CITATIONS", "errors": ["graph_evidence_used=False requires empty graph_evidence_aliases."], "parsed": parsed}

    if parsed.abstain:
        if parsed.predicate_groups:
            return {"ok": False, "failure_category": "INCONSISTENT_ABSTENTION", "errors": ["abstain=True requires predicate_groups=[]."], "parsed": parsed}
        return {"ok": True, "failure_category": None, "errors": [], "parsed": parsed, "resolved_candidate_ids": [], "serialized_condition": ""}

    if not parsed.predicate_groups or any(not grp for grp in parsed.predicate_groups):
        return {"ok": False, "failure_category": "EMPTY_OR_MALFORMED_PREDICATE_GROUPS", "errors": ["Non-abstaining decision requires >=1 non-empty predicate group."], "parsed": parsed}

    resolved_groups: List[List[str]] = []
    flat_ids: List[str] = []
    unknown_aliases: List[str] = []
    dup_in_group: List[str] = []
    for grp in parsed.predicate_groups:
        if len(grp) != len(set(grp)):
            dup_in_group.extend([a for a in grp if grp.count(a) > 1])
        rgrp: List[str] = []
        for alias in grp:
            cid = cand_map.get(alias)
            if not cid:
                unknown_aliases.append(alias)
            else:
                rgrp.append(cid)
                if cid not in flat_ids:
                    flat_ids.append(cid)
        resolved_groups.append(rgrp)

    if unknown_aliases:
        return {"ok": False, "failure_category": "UNKNOWN_CANDIDATE_ALIASES", "errors": [f"Unknown candidate aliases: {sorted(set(unknown_aliases))}"], "parsed": parsed}
    if dup_in_group:
        return {"ok": False, "failure_category": "DUPLICATE_ALIAS_IN_GROUP", "errors": [f"Duplicate alias(es) within predicate group: {sorted(set(dup_in_group))}"], "parsed": parsed}

    # Deterministically serialize bounded DNF: AND within group, OR between groups
    group_exprs = []
    for rgrp in resolved_groups:
        if len(rgrp) == 1:
            group_exprs.append(rgrp[0])
        else:
            inner = " and ".join(rgrp)
            group_exprs.append(f"({inner})" if len(resolved_groups) > 1 else inner)
    serialized_condition = " or ".join(group_exprs)

    return {
        "ok": True,
        "failure_category": None,
        "errors": [],
        "parsed": parsed,
        "resolved_groups": resolved_groups,
        "resolved_candidate_ids": flat_ids,
        "serialized_condition": serialized_condition,
        "resolved_graph_evidence_ids": [graph_map[a]["evidence_id"] for a in parsed.graph_evidence_aliases],
    }


def _build_validator_context(*, arm: str, ticket: Dict[str, Any], fus: Dict[str, Any]) -> DetectionGenerationContext:
    ls_cat = ticket["logsource_category"]
    allowed_fields = sorted(ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set()))
    ev_items: List[ContextEvidenceItem] = []
    for obs in fus["observed_facts"]:
        nf = obs.get("normalized_fields") or {}
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=obs["evidence_id"],
                evidence_role="observation",
                evidence_type="observation",
                source="structured_telemetry",
                normalized_value=str(nf.get("CommandLine") or nf.get("Image") or ""),
                raw_value=json.dumps(nf, ensure_ascii=False)[:480],
                context=f"logsource={obs.get('logsource_category')} fields={list(nf.keys())}",
                candidate_origin="OBSERVED",
            )
        )
    for ref in fus["reference_guidance"]:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=ref["evidence_id"],
                evidence_role="reference_knowledge",
                evidence_type=ref["record_kind"],
                source=ref.get("source") or "shared_catalog_v2",
                normalized_value=str(ref.get("canonical_text") or "")[:480],
                raw_value=str(ref.get("canonical_text") or "")[:480],
                context=f"origin={ref.get('retrieval_origin')}",
                candidate_origin="GRAPH_DISCOVERED" if ref.get("retrieval_origin") == "GRAPH_DISCOVERED" else "FLAT",
            )
        )
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=CASE_ID, title=ticket["title"], description=ticket["description"], source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": f"gate3-v3-{CASE_ID}-{arm}"},
        evidence_items=ev_items,
        detection_context={
            "required_log_sources": [ls_cat],
            "platforms": ["windows"],
            "required_fields": allowed_fields,
            "category_allowed_fields": {ls_cat: allowed_fields},
        },
    )


def _serialize_user_prompt(
    *,
    arm: str,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gb: Any,
    gpaths: List[Dict[str, Any]],
    alias_maps: Dict[str, Any],
) -> str:
    terms_by_ref: Dict[str, List[str]] = {}
    for h in gb.behavioral_hypotheses:
        terms_by_ref.setdefault(h.reference_knowledge_id, []).append(h.value)

    cand_by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    cand_registry_compact = []
    for alias, cid in alias_maps["candidate_alias_to_id"].items():
        h = cand_by_id[cid]
        cand_registry_compact.append({
            "alias": alias,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "obs_ref": h.observed_source_ref,
            "ref_id": h.reference_knowledge_id,
            "support": h.support_strength,
        })

    graph_evidence_compact = []
    graph_by_eid = {r["evidence_id"]: r for r in fus["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED"}
    for g_alias, g_info in alias_maps["graph_alias_to_item"].items():
        rec = graph_by_eid[g_info["evidence_id"]]
        graph_evidence_compact.append({
            "graph_alias": g_alias,
            "evidence_id": rec["evidence_id"],
            "record_kind": rec["record_kind"],
            "supporting_span": extract_supporting_span(rec["canonical_text"], ["schtasks", "/create"], max_chars=260),
        })

    payload = {
        "arm": arm,
        "security_ticket": {
            "case_id": ticket["case_id"],
            "title": ticket["title"],
            "description": ticket["description"],
            "platform": ticket["platform"],
            "logsource_category": ticket["logsource_category"],
        },
        "observed_facts": fus["observed_facts"],
        "reference_guidance": [
            {
                "evidence_id": r["evidence_id"],
                "record_kind": r["record_kind"],
                "retrieval_origin": r["retrieval_origin"],
                "supporting_span": extract_supporting_span(r["canonical_text"], terms_by_ref.get(r["evidence_id"], ["schtasks", "/create"]), max_chars=260),
            }
            for r in fus["reference_guidance"]
        ],
        "graph_evidence": graph_evidence_compact if arm == "M3" else [],
        "graph_paths": gpaths if arm == "M3" else [],
        "schema_constraints": gb.schema_constraints,
        "candidate_registry": cand_registry_compact,
    }
    return json.dumps(payload, ensure_ascii=False)


class PersistentDispatchLedger:
    def __init__(self, ledger_path: Path, *, max_requests: int = 2) -> None:
        self.ledger_path = ledger_path
        self.max_requests = max_requests

    def read_entries(self) -> List[Dict[str, Any]]:
        if not self.ledger_path.exists():
            return []
        return [json.loads(l) for l in self.ledger_path.read_text(encoding="utf-8").splitlines() if l.strip()]

    def reserved_or_completed_count(self) -> int:
        return sum(1 for e in self.read_entries() if e.get("event") == "RESERVED")

    def has_arm_dispatch(self, arm: str) -> bool:
        return any(e.get("arm") == arm and e.get("event") == "RESERVED" for e in self.read_entries())

    def reserve(self, *, arm: str, request_sha256: str) -> None:
        if self.has_arm_dispatch(arm):
            raise RuntimeError(f"Arm '{arm}' already has a dispatch record in ledger; automatic retry is forbidden.")
        if self.reserved_or_completed_count() >= self.max_requests:
            raise RuntimeError(f"Dispatch budget exhausted: {self.reserved_or_completed_count()} >= {self.max_requests}.")
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": _utc_now(), "event": "RESERVED", "arm": arm, "request_sha256": request_sha256}) + "\n")

    def finalize(self, *, arm: str, status: str, detail: Optional[str] = None) -> None:
        with self.ledger_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": _utc_now(), "event": status, "arm": arm, "detail": detail}) + "\n")


def verify_ollama_model_digest(*, tags_endpoint: str, model: str, pinned_digest: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(tags_endpoint, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    for m in data.get("models", []):
        if m.get("name") == model:
            actual = str(m.get("digest") or "")
            if actual == pinned_digest:
                return actual
            raise RuntimeError(f"Exact model digest mismatch for '{model}': actual='{actual}' != pinned='{pinned_digest}'")
    raise RuntimeError(f"Model '{model}' not found in local Ollama tags at {tags_endpoint}")


def process_arm_downstream_v3(
    *,
    arm: str,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gb: Any,
    alias_maps: Dict[str, Any],
    content_str: str,
    eval_evs: List[_EvalEvent],
    out_dir: Path,
) -> Dict[str, Any]:
    res = validate_and_resolve_v3_decision(content_str=content_str, alias_maps=alias_maps)
    if not res["ok"]:
        return {
            "status": res["failure_category"],
            "errors": res["errors"],
            "llm_decision": res["parsed"].model_dump() if res["parsed"] else None,
            "validator_status": "NOT_RUN",
            "sigma_status": "NOT_RUN",
            "pysigma_valid": None,
            "diagnostic_replay": None,
        }

    parsed: Gate3V3LLMDecision = res["parsed"]
    if parsed.abstain:
        return {
            "status": "LLM_ABSTAINED",
            "llm_decision": parsed.model_dump(),
            "validator_status": "NOT_RUN",
            "sigma_status": "NOT_RUN",
            "pysigma_valid": None,
            "diagnostic_replay": None,
        }

    mat = materialize_gsel_v2_candidates(
        ticket_id=CASE_ID,
        evidence_bundle_id=f"gate3-v3-{CASE_ID}-{arm}",
        title=f"GATE3 V3 LIVE {CASE_ID} {arm}",
        detection_objective=parsed.detection_objective,
        logsource_category=ticket["logsource_category"],
        selected_candidate_ids=res["resolved_candidate_ids"],
        condition=res["serialized_condition"],
        gsel_bundle=gb,
    )
    if not mat["spec_dict"]:
        return {"status": mat["status"], "llm_decision": parsed.model_dump(), "materialization": mat, "validator_status": "NOT_RUN", "sigma_status": "NOT_RUN", "pysigma_valid": None, "diagnostic_replay": None}

    c0 = verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gb)
    if not c0["c0_accepted"]:
        return {"status": "C0_V2_REJECTED", "llm_decision": parsed.model_dump(), "materialization": mat, "c0_v2": c0, "validator_status": "NOT_RUN", "sigma_status": "NOT_RUN", "pysigma_valid": None, "diagnostic_replay": None}

    spec_obj = DetectionSpecification.model_validate(mat["spec_dict"])
    ctx = _build_validator_context(arm=arm, ticket=ticket, fus=fus)
    v_st, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, ctx)
    spec_obj.validation_status = v_st
    spec_obj.validation_messages = val_msgs
    spec_obj.validated_confidence = val_conf
    if v_st != ValidationStatus.VERIFIED:
        return {"status": "VALIDATOR_NOT_VERIFIED", "llm_decision": parsed.model_dump(), "materialization": mat, "c0_v2": c0, "validator_status": v_st.value, "validator_uncalibrated_score": val_conf, "validator_messages": val_msgs, "sigma_status": "NOT_RUN", "pysigma_valid": None, "diagnostic_replay": None}

    comp = DeterministicSigmaCompiler().compile(spec_obj, ctx)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        return {"status": "SIGMA_COMPILATION_FAILED", "llm_decision": parsed.model_dump(), "materialization": mat, "c0_v2": c0, "validator_status": v_st.value, "validator_uncalibrated_score": val_conf, "sigma_status": comp.status.value, "pysigma_valid": None, "diagnostic_replay": None}

    ps = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    ps_valid = len(ps.errors) == 0
    replay_out = None
    if ps_valid:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"GATE3_V3_{arm}_RULE.yml").write_text(comp.yaml_rule, encoding="utf-8", newline="\n")
        preds = [
            ExecutablePredicate(
                selection_id=s["selection_id"],
                field=s["field"],
                operator=PredicateOperator(s["operator"]),
                expected_value=s["value"],
                evidence_ids=list(s["evidence_ids"]),
            )
            for s in mat["spec_dict"]["selection_conditions"]
        ]
        er = ExecutableRule(
            rule_id=f"gate3-v3-{CASE_ID}-{arm}",
            case_id=CASE_ID,
            title=spec_obj.title,
            logsource=mat["spec_dict"]["log_source"],
            predicates=preds,
            condition=ExecutableCondition(
                condition_raw=mat["spec_dict"]["condition"],
                ast_node=parse_condition(mat["spec_dict"]["condition"]),
                required_selection_ids=[p.selection_id for p in preds],
            ),
        )
        traces = replay_events(er, eval_evs, _logsource_getter)
        agg = aggregate_replay_traces(traces)
        replay_out = {"confusion_matrix": agg["confusion_matrix"], "traces": traces}

    return {
        "status": "SUCCEEDED" if ps_valid else "PYSIGMA_FAILED",
        "llm_decision": parsed.model_dump(),
        "deterministic_resolution": {
            "resolved_groups": res["resolved_groups"],
            "resolved_candidate_ids": res["resolved_candidate_ids"],
            "serialized_condition": res["serialized_condition"],
            "reconstructed_evidence_ids": mat["spec_dict"]["evidence_ids"],
            "llm_cited_graph_evidence_ids": res["resolved_graph_evidence_ids"],
        },
        "materialization": mat,
        "c0_v2": c0,
        "validator_status": v_st.value,
        "validator_uncalibrated_score": val_conf,
        "validator_messages": val_msgs,
        "sigma_status": comp.status.value,
        "pysigma_valid": ps_valid,
        "pysigma_errors": ps.errors,
        "diagnostic_replay": replay_out,
    }


def _call_ollama_once(request_body: Dict[str, Any]) -> Dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        RUNTIME_CONFIG["endpoint"],
        data=json.dumps(request_body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.monotonic()
    with opener.open(req, timeout=RUNTIME_CONFIG["http_timeout_seconds"]) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    return {"raw_response": raw, "elapsed_seconds": round(time.monotonic() - t0, 3)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["dry-run", "execute"], default="dry-run")
    parser.add_argument("--authorize-live-pair", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest_path = OUT_DIR / "GATE3_V3_CONFIGURATION_MANIFEST.json"

    cdir = CASES_DIR / CASE_ID
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])

    s1 = ingest_st1_v2(ticket_id=CASE_ID, title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    s2_m3 = enrich_st2_v2(s1, canonical_entities_path=ROOT / "outputs/canonical_entities.json", kg_nodes_path=KG_DIR / "runtime_nodes.jsonl", kg_edges_path=KG_DIR / "runtime_edges.jsonl")

    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")
    q = f"{ticket['title']} {ticket['description']} " + " ".join(
        f"{o.normalized_fields.get('Image', '')} {o.normalized_fields.get('CommandLine', '')}"
        for o in s1.structured_observations
    )
    flat_m2 = retriever.retrieve_flat_m2_hybrid(q, top_k=12, require_real_dense=True)
    flat_m3, kg_m3, paths_m3 = retriever.retrieve_with_kg_m3(q, s2_m3, top_k=8, max_kg_expand=4, use_hybrid_rrf=True, require_real_dense=True)

    arms_prep: Dict[str, Any] = {}
    reg_summary: Dict[str, Any] = {}
    for arm, fus, gpaths in (
        ("M2", fuse_v2_research(st1_out=s1, flat_results=flat_m2, max_reference_guidance=12), []),
        ("M3", fuse_v2_research(st1_out=s1, flat_results=flat_m3, kg_results=kg_m3, graph_paths=paths_m3, max_reference_guidance=12), paths_m3),
    ):
        gb = build_gsel_v2_behavioral_bundle(
            logsource_category=ticket["logsource_category"],
            detection_objective=ticket["description"],
            observed_records=fus["observed_facts"],
            reference_records=fus["reference_guidance"],
        )
        alias_maps = build_alias_maps(gb, gpaths, fus)
        schema_dict = build_gate3_v3_response_schema(
            list(alias_maps["candidate_alias_to_id"].keys()),
            list(alias_maps["graph_alias_to_item"].keys()) if arm == "M3" else [],
        )
        user_prompt = _serialize_user_prompt(arm=arm, ticket=ticket, fus=fus, gb=gb, gpaths=gpaths, alias_maps=alias_maps)
        tok_info = enforce_context_budget(
            SYSTEM_PROMPT,
            user_prompt,
            schema_dict,
            num_ctx=RUNTIME_CONFIG["num_ctx"],
            num_predict=RUNTIME_CONFIG["num_predict"],
        )
        full_prompt_text = f"=== SYSTEM ===\n{SYSTEM_PROMPT}\n\n=== USER ===\n{user_prompt}"
        if args.mode == "dry-run":
            (OUT_DIR / f"GATE3_V3_{arm}_PROMPT.txt").write_text(full_prompt_text, encoding="utf-8", newline="\n")
            (OUT_DIR / f"GATE3_V3_{arm}_ALIAS_MAP.json").write_text(json.dumps(alias_maps, indent=2), encoding="utf-8", newline="\n")
            (OUT_DIR / f"GATE3_V3_{arm}_SCHEMA.json").write_text(json.dumps(schema_dict, indent=2), encoding="utf-8", newline="\n")

        arms_prep[arm] = {"fus": fus, "gb": gb, "alias_maps": alias_maps, "schema_dict": schema_dict, "user_prompt": user_prompt}
        reg_summary[arm] = {
            "candidate_records": len(gb.behavioral_hypotheses),
            "unique_normalized_predicates": count_unique_normalized_predicates(gb.behavioral_hypotheses),
            "graph_aliases": list(alias_maps["graph_alias_to_item"].keys()) if arm == "M3" else [],
            "prompt_sha256": _sha256_bytes(full_prompt_text.encode("utf-8")),
            "schema_sha256": _sha256_bytes(json.dumps(schema_dict, sort_keys=True).encode("utf-8")),
            "token_estimate": tok_info,
        }

    if args.mode == "dry-run":
        verify_ollama_model_digest(
            tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
            model=RUNTIME_CONFIG["model"],
            pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
        )
        manifest = {
            "gate": "GATE_3_V3_FINAL_STRUCTURED_DECISION_PUB05",
            "mode_run": "dry-run",
            "live_authorization": "NOT_GRANTED_DRY_RUN",
            "case_id": CASE_ID,
            "runtime_config": RUNTIME_CONFIG,
            "gate2_manifest_sha256": _sha256_file(GATE2_DIR / "GATE2_CONFIGURATION_MANIFEST.json"),
            "catalog_sha256": _sha256_file(CAT_PATH),
            "script_sha256": _sha256_file(Path(__file__)),
            "arms_summary": reg_summary,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8", newline="\n")
        print("GATE3_V3_DRY_RUN_OK", json.dumps({"manifest_sha256": _sha256_file(manifest_path), "arms_summary": reg_summary}, indent=2))
        return

    # Live execution pre-dispatch gates
    if not args.authorize_live_pair:
        raise SystemExit("Refusing live execution without --authorize-live-pair.")
    if not manifest_path.exists():
        raise SystemExit("Frozen dry-run manifest missing; run --mode dry-run first.")
    actual_manifest_sha = _sha256_file(manifest_path)
    if not args.expected_manifest_sha256 or actual_manifest_sha != args.expected_manifest_sha256:
        raise SystemExit(f"Manifest SHA-256 mismatch: actual={actual_manifest_sha} != expected={args.expected_manifest_sha256}")

    frozen_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen_manifest.get("script_sha256") != _sha256_file(Path(__file__)):
        raise SystemExit("Current script_sha256 does not match frozen manifest.")
    if frozen_manifest.get("catalog_sha256") != _sha256_file(CAT_PATH):
        raise SystemExit("Current catalog_sha256 does not match frozen manifest.")
    if frozen_manifest.get("gate2_manifest_sha256") != _sha256_file(GATE2_DIR / "GATE2_CONFIGURATION_MANIFEST.json"):
        raise SystemExit("Current gate2_manifest_sha256 does not match frozen manifest.")
    if frozen_manifest.get("runtime_config") != RUNTIME_CONFIG:
        raise SystemExit("Current RUNTIME_CONFIG does not match frozen manifest.")

    for arm in ("M2", "M3"):
        pfile = OUT_DIR / f"GATE3_V3_{arm}_PROMPT.txt"
        expected_p_sha = frozen_manifest["arms_summary"][arm]["prompt_sha256"]
        disk_lf_sha = _sha256_bytes(pfile.read_bytes().replace(b"\r\n", b"\n")) if pfile.exists() else ""
        if not pfile.exists() or (_sha256_file(pfile) != expected_p_sha and disk_lf_sha != expected_p_sha):
            raise SystemExit(f"Frozen prompt mismatch on disk for {arm}.")
        if reg_summary[arm]["prompt_sha256"] != expected_p_sha:
            raise SystemExit(f"Regenerated prompt hash mismatch for {arm}; aborting.")

    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
        model=RUNTIME_CONFIG["model"],
        pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

    live_dir = OUT_DIR / "live_run"
    live_dir.mkdir(parents=True, exist_ok=True)
    lock_path = live_dir / "GATE3_V3_RUNNER.lock"
    try:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(lock_fd, f"pid={os.getpid()} ts={_utc_now()}\n".encode("utf-8"))
        os.close(lock_fd)
    except FileExistsError:
        raise SystemExit(f"Another Gate 3 V3 runner process is active or lock remains at {lock_path}.")

    try:
        ledger = PersistentDispatchLedger(live_dir / "GATE3_V3_DISPATCH_LEDGER.jsonl", max_requests=RUNTIME_CONFIG["max_planned_requests"])
        if ledger.read_entries():
            raise SystemExit(f"Existing dispatch reservations found in {ledger.ledger_path}; refusing fresh run.")

        approved_gt = json.loads((BAL_DIR / "SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json").read_text(encoding="utf-8"))
        gt_events = {e["event_uid"]: e for c in approved_gt["cases"] if c["case_id"] == CASE_ID for e in c["events"]}
        eval_lines = [json.loads(l) for l in (cdir / "evaluation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        eval_evs = [_EvalEvent(e["event_uid"], gt_events[e["event_uid"]]["final_label"], CASE_ID, e) for e in eval_lines]

        live_results: Dict[str, Any] = {}
        for arm in ("M2", "M3"):
            req_body = {
                "model": RUNTIME_CONFIG["model"],
                "stream": False,
                "format": arms_prep[arm]["schema_dict"],
                "options": {
                    "num_ctx": RUNTIME_CONFIG["num_ctx"],
                    "num_predict": RUNTIME_CONFIG["num_predict"],
                    "num_gpu": RUNTIME_CONFIG["num_gpu"],
                },
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": arms_prep[arm]["user_prompt"]},
                ],
            }
            req_bytes = json.dumps(req_body, indent=2, ensure_ascii=False).encode("utf-8")
            req_sha = _sha256_bytes(req_bytes)
            (live_dir / f"{arm}_request.json").write_bytes(req_bytes)

            ledger.reserve(arm=arm, request_sha256=req_sha)
            try:
                call_res = _call_ollama_once(req_body)
            except Exception as exc:
                (live_dir / f"{arm}_dispatch_error.json").write_text(json.dumps({"arm": arm, "error": str(exc)}, indent=2), encoding="utf-8")
                ledger.finalize(arm=arm, status="FAILED_UNCERTAIN", detail=str(exc))
                live_results[arm] = {"status": "DISPATCH_ERROR", "error": str(exc)}
                continue

            (live_dir / f"{arm}_raw_response.json").write_text(json.dumps(call_res, indent=2, ensure_ascii=False), encoding="utf-8")
            ledger.finalize(arm=arm, status="COMPLETED")

            raw_resp = call_res["raw_response"]
            content_str = ((raw_resp.get("message") or {}).get("content") or "").strip()
            try:
                downstream = process_arm_downstream_v3(
                    arm=arm,
                    ticket=ticket,
                    fus=arms_prep[arm]["fus"],
                    gb=arms_prep[arm]["gb"],
                    alias_maps=arms_prep[arm]["alias_maps"],
                    content_str=content_str,
                    eval_evs=eval_evs,
                    out_dir=live_dir,
                )
            except Exception as exc:
                downstream = {"status": "DOWNSTREAM_EXCEPTION", "error": str(exc)}

            live_results[arm] = {
                "elapsed_seconds": call_res["elapsed_seconds"],
                "prompt_eval_count": raw_resp.get("prompt_eval_count"),
                "eval_count": raw_resp.get("eval_count"),
                **downstream,
            }
            (live_dir / f"{arm}_result.json").write_text(json.dumps(live_results[arm], indent=2), encoding="utf-8")

        (live_dir / "GATE3_V3_LIVE_RESULTS.json").write_text(json.dumps(live_results, indent=2), encoding="utf-8")
        print("GATE3_V3_LIVE_OK", json.dumps({k: v.get("status") for k, v in live_results.items()}, indent=2))
    finally:
        lock_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
